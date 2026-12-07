"""FT-Transformer (Feature Tokenizer + Transformer) architecture for tabular IDS."""

from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any, Dict, List, Optional

import numpy as np
import torch
import torch.nn as nn
from torch.utils.data import DataLoader, TensorDataset


class NumericalFeatureTokenizer(nn.Module):
    """Maps each scalar numerical feature x_j into a d_token embedding: x_j * W_j + b_j."""

    def __init__(self, num_features: int, d_token: int) -> None:
        super().__init__()
        self.weight = nn.Parameter(torch.empty(num_features, d_token))
        self.bias = nn.Parameter(torch.empty(num_features, d_token))
        bound = 1.0 / math.sqrt(d_token)
        nn.init.uniform_(self.weight, -bound, bound)
        nn.init.uniform_(self.bias, -bound, bound)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        # x: [batch, num_features] -> [batch, num_features, d_token]
        return x.unsqueeze(-1) * self.weight.unsqueeze(0) + self.bias.unsqueeze(0)


class FTTransformerBlock(nn.Module):
    """Pre-norm Transformer encoder block with Multi-Head Self-Attention and FFN."""

    def __init__(
        self,
        d_token: int,
        n_heads: int,
        dropout: float = 0.2,
        ffn_factor: float = 4 / 3,
    ) -> None:
        super().__init__()
        self.norm1 = nn.LayerNorm(d_token)
        self.attn = nn.MultiheadAttention(
            embed_dim=d_token,
            num_heads=n_heads,
            dropout=dropout,
            batch_first=True,
        )
        self.attn_dropout = nn.Dropout(dropout)

        ffn_hidden = max(d_token, int(d_token * ffn_factor))
        self.norm2 = nn.LayerNorm(d_token)
        self.ffn = nn.Sequential(
            nn.Linear(d_token, ffn_hidden),
            nn.GELU(),
            nn.Dropout(dropout),
            nn.Linear(ffn_hidden, d_token),
            nn.Dropout(dropout),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        h = self.norm1(x)
        attn_out, _ = self.attn(h, h, h, need_weights=False)
        x = x + self.attn_dropout(attn_out)
        x = x + self.ffn(self.norm2(x))
        return x


class FTTransformerNet(nn.Module):
    """Full FT-Transformer with [CLS] token, feature tokenizer, transformer stack, and head."""

    def __init__(
        self,
        num_features: int,
        num_classes: int,
        d_token: int = 64,
        n_layers: int = 3,
        n_heads: int = 4,
        dropout: float = 0.15,
        cat_cardinalities: Optional[List[int]] = None,
    ) -> None:
        super().__init__()
        self.num_features = num_features
        self.num_classes = num_classes
        self.d_token = d_token
        self.n_layers = n_layers
        self.n_heads = n_heads
        self.dropout = dropout

        self.num_tokenizer = NumericalFeatureTokenizer(num_features, d_token)
        self.cat_embeddings = nn.ModuleList(
            [nn.Embedding(card, d_token) for card in (cat_cardinalities or [])]
        )
        self.cls_token = nn.Parameter(torch.zeros(1, 1, d_token))
        nn.init.normal_(self.cls_token, std=0.02)

        self.blocks = nn.ModuleList(
            [FTTransformerBlock(d_token=d_token, n_heads=n_heads, dropout=dropout) for _ in range(n_layers)]
        )
        self.head = nn.Sequential(
            nn.LayerNorm(d_token),
            nn.GELU(),
            nn.Dropout(dropout),
            nn.Linear(d_token, num_classes),
        )

    def forward(self, x_num: torch.Tensor, x_cat: Optional[torch.Tensor] = None) -> torch.Tensor:
        tokens = self.num_tokenizer(x_num)
        if x_cat is not None and len(self.cat_embeddings) > 0:
            cat_tokens = torch.stack(
                [emb(x_cat[:, i]) for i, emb in enumerate(self.cat_embeddings)], dim=1
            )
            tokens = torch.cat([tokens, cat_tokens], dim=1)

        cls_tokens = self.cls_token.expand(x_num.size(0), -1, -1)
        x = torch.cat([cls_tokens, tokens], dim=1)
        for block in self.blocks:
            x = block(x)
        cls_repr = x[:, 0]
        return self.head(cls_repr)


class FTTransformerIDSModel:
    """High-level trainer, predictor, and serializer for FT-Transformer IDS."""

    def __init__(
        self,
        num_features: int,
        num_classes: int,
        d_token: int = 64,
        n_layers: int = 3,
        n_heads: int = 4,
        dropout: float = 0.15,
        lr: float = 1e-3,
        weight_decay: float = 1e-4,
        batch_size: int = 512,
        epochs: int = 20,
        patience: int = 4,
        use_gpu: bool = True,
    ) -> None:
        self.num_features = num_features
        self.num_classes = num_classes
        self.d_token = d_token
        self.n_layers = n_layers
        self.n_heads = n_heads
        self.dropout = dropout
        self.lr = lr
        self.weight_decay = weight_decay
        self.batch_size = batch_size
        self.epochs = epochs
        self.patience = patience
        self.device = torch.device("cuda" if (use_gpu and torch.cuda.is_available()) else "cpu")

        self.net = FTTransformerNet(
            num_features=num_features,
            num_classes=num_classes,
            d_token=d_token,
            n_layers=n_layers,
            n_heads=n_heads,
            dropout=dropout,
        ).to(self.device)
        self.class_names_: List[str] = []
        self.feature_names_: List[str] = []
        self.history_: Dict[str, List[float]] = {"train_loss": [], "val_loss": [], "val_acc": []}

    def fit(
        self,
        X_train: np.ndarray,
        y_train: np.ndarray,
        X_val: np.ndarray,
        y_val: np.ndarray,
        feature_names: Optional[List[str]] = None,
        class_names: Optional[List[str]] = None,
        checkpoint_dir: Optional[str | Path] = None,
    ) -> "FTTransformerIDSModel":
        self.feature_names_ = feature_names or [f"f_{i}" for i in range(self.num_features)]
        self.class_names_ = class_names or [str(i) for i in range(self.num_classes)]

        train_ds = TensorDataset(
            torch.tensor(X_train, dtype=torch.float32),
            torch.tensor(y_train, dtype=torch.long),
        )
        val_ds = TensorDataset(
            torch.tensor(X_val, dtype=torch.float32),
            torch.tensor(y_val, dtype=torch.long),
        )
        train_loader = DataLoader(train_ds, batch_size=self.batch_size, shuffle=True, pin_memory=(self.device.type == "cuda"))
        val_loader = DataLoader(val_ds, batch_size=self.batch_size * 2, shuffle=False)

        # Class weights (dampened sqrt inverse frequency to preserve stability)
        counts = np.bincount(y_train, minlength=self.num_classes).astype(np.float64)
        counts = np.maximum(counts, 1.0)
        weights = np.sqrt(counts.sum() / (self.num_classes * counts))
        weights = np.clip(weights, 0.25, 10.0)
        criterion = nn.CrossEntropyLoss(
            weight=torch.tensor(weights, dtype=torch.float32, device=self.device)
        )
        optimizer = torch.optim.AdamW(self.net.parameters(), lr=self.lr, weight_decay=self.weight_decay)
        scheduler = torch.optim.lr_scheduler.ReduceLROnPlateau(optimizer, mode="min", factor=0.5, patience=2)
        use_amp = self.device.type == "cuda"
        scaler = torch.amp.GradScaler("cuda", enabled=use_amp)

        best_val_loss = float("inf")
        best_state = None
        no_improve = 0

        for epoch in range(self.epochs):
            self.net.train()
            train_loss_sum = 0.0
            train_n = 0
            for xb, yb in train_loader:
                xb = xb.to(self.device, non_blocking=True)
                yb = yb.to(self.device, non_blocking=True)
                optimizer.zero_grad(set_to_none=True)
                with torch.amp.autocast("cuda", enabled=use_amp):
                    logits = self.net(xb)
                    loss = criterion(logits, yb)
                scaler.scale(loss).backward()
                scaler.unscale_(optimizer)
                torch.nn.utils.clip_grad_norm_(self.net.parameters(), 1.0)
                scaler.step(optimizer)
                scaler.update()
                train_loss_sum += float(loss.item()) * xb.size(0)
                train_n += xb.size(0)

            val_loss, val_acc = self._evaluate_loader(val_loader, criterion, use_amp)
            scheduler.step(val_loss)
            self.history_["train_loss"].append(train_loss_sum / max(1, train_n))
            self.history_["val_loss"].append(val_loss)
            self.history_["val_acc"].append(val_acc)

            if val_loss < best_val_loss:
                best_val_loss = val_loss
                best_state = {k: v.detach().cpu().clone() for k, v in self.net.state_dict().items()}
                no_improve = 0
                if checkpoint_dir is not None:
                    self.save(checkpoint_dir)
            else:
                no_improve += 1
                if no_improve >= self.patience:
                    break

        if best_state is not None:
            self.net.load_state_dict(best_state)
        return self

    def _evaluate_loader(self, loader: DataLoader, criterion: nn.Module, use_amp: bool) -> tuple[float, float]:
        self.net.eval()
        loss_sum = 0.0
        correct = 0
        total = 0
        with torch.no_grad():
            for xb, yb in loader:
                xb = xb.to(self.device)
                yb = yb.to(self.device)
                with torch.amp.autocast("cuda", enabled=use_amp):
                    logits = self.net(xb)
                    loss = criterion(logits, yb)
                loss_sum += float(loss.item()) * xb.size(0)
                preds = torch.argmax(logits, dim=1)
                correct += int((preds == yb).sum().item())
                total += xb.size(0)
        return loss_sum / max(1, total), correct / max(1, total)

    def predict_proba(self, X: np.ndarray, batch_size: int = 1024) -> np.ndarray:
        self.net.eval()
        probs_list: List[np.ndarray] = []
        with torch.no_grad():
            for i in range(0, len(X), batch_size):
                xb = torch.tensor(X[i : i + batch_size], dtype=torch.float32, device=self.device)
                logits = self.net(xb)
                probs = torch.softmax(logits, dim=1).cpu().numpy()
                probs_list.append(probs)
        return np.vstack(probs_list) if probs_list else np.empty((0, self.num_classes), dtype=np.float32)

    def predict(self, X: np.ndarray) -> np.ndarray:
        return np.argmax(self.predict_proba(X), axis=1)

    def save(self, directory: str | Path) -> Path:
        out_dir = Path(directory)
        out_dir.mkdir(parents=True, exist_ok=True)
        ckpt_path = out_dir / "ft_transformer.pt"
        torch.save(
            {
                "state_dict": self.net.state_dict(),
                "config": {
                    "num_features": self.num_features,
                    "num_classes": self.num_classes,
                    "d_token": self.d_token,
                    "n_layers": self.n_layers,
                    "n_heads": self.n_heads,
                    "dropout": self.dropout,
                },
                "class_names": self.class_names_,
                "feature_names": self.feature_names_,
                "history": self.history_,
            },
            ckpt_path,
        )
        meta = {
            "model_type": "ft_transformer",
            "num_features": self.num_features,
            "num_classes": self.num_classes,
            "d_token": self.d_token,
            "n_layers": self.n_layers,
            "n_heads": self.n_heads,
            "class_names": self.class_names_,
            "history": self.history_,
        }
        (out_dir / "metadata.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
        return ckpt_path

    @classmethod
    def load(cls, directory: str | Path, use_gpu: bool = True) -> "FTTransformerIDSModel":
        ckpt = torch.load(Path(directory) / "ft_transformer.pt", map_location="cpu", weights_only=False)
        cfg = ckpt["config"]
        instance = cls(
            num_features=cfg["num_features"],
            num_classes=cfg["num_classes"],
            d_token=cfg["d_token"],
            n_layers=cfg["n_layers"],
            n_heads=cfg["n_heads"],
            dropout=cfg["dropout"],
            use_gpu=use_gpu,
        )
        instance.net.load_state_dict(ckpt["state_dict"])
        instance.net.to(instance.device)
        instance.class_names_ = ckpt.get("class_names", [])
        instance.feature_names_ = ckpt.get("feature_names", [])
        instance.history_ = ckpt.get("history", {})
        return instance
