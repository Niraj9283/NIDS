"""Sequential LSTM intrusion detection model with sliding-window sequence builder."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import numpy as np
import torch
import torch.nn as nn
from torch.utils.data import DataLoader, TensorDataset


def build_ordered_sequences(
    X: np.ndarray,
    y: Optional[np.ndarray] = None,
    seq_len: int = 10,
    stride: int = 1,
    group_ids: Optional[np.ndarray] = None,
) -> Tuple[np.ndarray, Optional[np.ndarray]]:
    """Construct temporal sliding-window sequences along ordered flows.

    Respects group boundaries (e.g. source capture file) so sequences never cross
    unrelated capture days/files. Target label corresponds to the final step in the window.
    """
    if len(X) == 0:
        empty_x = np.empty((0, seq_len, X.shape[1]), dtype=np.float32)
        empty_y = np.empty((0,), dtype=np.int64) if y is not None else None
        return empty_x, empty_y

    sequences: List[np.ndarray] = []
    targets: List[int] = []

    if group_ids is None:
        group_ids = np.zeros(len(X), dtype=np.int64)

    unique_groups = []
    seen = set()
    for g in group_ids:
        if g not in seen:
            seen.add(g)
            unique_groups.append(g)

    for g in unique_groups:
        mask = np.where(group_ids == g)[0]
        Xg = X[mask]
        yg = y[mask] if y is not None else None
        if len(Xg) < seq_len:
            # Left-pad short sequence cleanly with first flow
            pad_len = seq_len - len(Xg)
            pad_block = np.repeat(Xg[:1], pad_len, axis=0)
            seq = np.vstack([pad_block, Xg])
            sequences.append(seq)
            if yg is not None:
                targets.append(int(yg[-1]))
            continue

        for start in range(0, len(Xg) - seq_len + 1, stride):
            end = start + seq_len
            sequences.append(Xg[start:end])
            if yg is not None:
                targets.append(int(yg[end - 1]))

    X_seq = np.asarray(sequences, dtype=np.float32)
    y_seq = np.asarray(targets, dtype=np.int64) if y is not None else None
    return X_seq, y_seq


def build_host_grouped_sequences(
    X: np.ndarray,
    y: Optional[np.ndarray] = None,
    host_ids: Optional[np.ndarray] = None,
    timestamps: Optional[np.ndarray] = None,
    seq_len: int = 8,
    stride: int = 1,
) -> Tuple[np.ndarray, Optional[np.ndarray], np.ndarray]:
    """Build chronologically ordered sequences strictly grouped by host/context.

    Returns (X_seq, y_seq, is_incomplete_mask) where is_incomplete_mask[i] is True
    when sequence i was shorter than seq_len and left-padded safely.
    """
    if len(X) == 0:
        empty_x = np.empty((0, seq_len, X.shape[1]), dtype=np.float32)
        empty_y = np.empty((0,), dtype=np.int64) if y is not None else None
        return empty_x, empty_y, np.empty((0,), dtype=bool)

    if host_ids is None:
        host_ids = np.zeros(len(X), dtype=np.int64)

    sequences: List[np.ndarray] = []
    targets: List[int] = []
    incomplete_flags: List[bool] = []

    unique_hosts: List[object] = []
    seen = set()
    for h in host_ids:
        if h not in seen:
            seen.add(h)
            unique_hosts.append(h)

    for h in unique_hosts:
        idx = np.where(host_ids == h)[0]
        if timestamps is not None:
            order = np.argsort(timestamps[idx], kind="mergesort")
            idx = idx[order]
        Xh = X[idx]
        yh = y[idx] if y is not None else None
        if len(Xh) < seq_len:
            pad_len = seq_len - len(Xh)
            pad_block = np.repeat(Xh[:1], pad_len, axis=0)
            sequences.append(np.vstack([pad_block, Xh]))
            incomplete_flags.append(True)
            if yh is not None:
                targets.append(int(yh[-1]))
            continue

        for start in range(0, len(Xh) - seq_len + 1, stride):
            end = start + seq_len
            sequences.append(Xh[start:end])
            incomplete_flags.append(False)
            if yh is not None:
                targets.append(int(yh[end - 1]))

    X_seq = np.asarray(sequences, dtype=np.float32)
    y_seq = np.asarray(targets, dtype=np.int64) if y is not None else None
    return X_seq, y_seq, np.asarray(incomplete_flags, dtype=bool)


class HostSequenceBuffer:
    """Streaming per-host chronological sequence buffer for live LSTM inference."""

    def __init__(self, seq_len: int = 8, max_hosts: int = 10_000) -> None:
        self.seq_len = seq_len
        self.max_hosts = max_hosts
        self._buffers: Dict[str, List[np.ndarray]] = {}

    def push_and_build(self, host_id: str, feature_vec: np.ndarray) -> Tuple[np.ndarray, bool]:
        if host_id not in self._buffers and len(self._buffers) >= self.max_hosts:
            oldest = next(iter(self._buffers))
            self._buffers.pop(oldest, None)
        buf = self._buffers.setdefault(host_id, [])
        buf.append(np.asarray(feature_vec, dtype=np.float32).ravel())
        if len(buf) > self.seq_len:
            del buf[:-self.seq_len]
        is_incomplete = len(buf) < self.seq_len
        if is_incomplete:
            pad = [buf[0]] * (self.seq_len - len(buf))
            seq = np.stack(pad + buf, axis=0)
        else:
            seq = np.stack(buf[-self.seq_len :], axis=0)
        return seq[np.newaxis, :, :], is_incomplete


class LSTMClassifierNet(nn.Module):
    """Multi-layer LSTM network with classification head."""

    def __init__(
        self,
        num_features: int,
        num_classes: int,
        hidden_dim: int = 96,
        num_layers: int = 2,
        dropout: float = 0.25,
    ) -> None:
        super().__init__()
        self.lstm = nn.LSTM(
            input_size=num_features,
            hidden_size=hidden_dim,
            num_layers=num_layers,
            batch_first=True,
            dropout=dropout if num_layers > 1 else 0.0,
        )
        self.norm = nn.LayerNorm(hidden_dim)
        self.head = nn.Sequential(
            nn.Dropout(dropout),
            nn.Linear(hidden_dim, hidden_dim // 2),
            nn.GELU(),
            nn.Dropout(dropout),
            nn.Linear(hidden_dim // 2, num_classes),
        )

    def forward(self, x_seq: torch.Tensor) -> torch.Tensor:
        out, _ = self.lstm(x_seq)
        last_hidden = self.norm(out[:, -1, :])
        return self.head(last_hidden)


class LSTMIDSModel:
    """High-level sequential LSTM IDS model supporting sequence and single-flow inference."""

    def __init__(
        self,
        num_features: int,
        num_classes: int,
        seq_len: int = 10,
        hidden_dim: int = 96,
        num_layers: int = 2,
        dropout: float = 0.25,
        lr: float = 1e-3,
        batch_size: int = 256,
        epochs: int = 18,
        patience: int = 4,
        use_gpu: bool = True,
    ) -> None:
        self.num_features = num_features
        self.num_classes = num_classes
        self.seq_len = seq_len
        self.hidden_dim = hidden_dim
        self.num_layers = num_layers
        self.dropout = dropout
        self.lr = lr
        self.batch_size = batch_size
        self.epochs = epochs
        self.patience = patience
        self.device = torch.device("cuda" if (use_gpu and torch.cuda.is_available()) else "cpu")

        self.net = LSTMClassifierNet(
            num_features=num_features,
            num_classes=num_classes,
            hidden_dim=hidden_dim,
            num_layers=num_layers,
            dropout=dropout,
        ).to(self.device)
        self.class_names_: List[str] = []
        self.feature_names_: List[str] = []
        self.history_: Dict[str, List[float]] = {"train_loss": [], "val_loss": [], "val_acc": []}

    def fit(
        self,
        X_train_seq: np.ndarray,
        y_train_seq: np.ndarray,
        X_val_seq: np.ndarray,
        y_val_seq: np.ndarray,
        feature_names: Optional[List[str]] = None,
        class_names: Optional[List[str]] = None,
        checkpoint_dir: Optional[str | Path] = None,
    ) -> "LSTMIDSModel":
        self.feature_names_ = feature_names or [f"f_{i}" for i in range(self.num_features)]
        self.class_names_ = class_names or [str(i) for i in range(self.num_classes)]

        train_ds = TensorDataset(
            torch.tensor(X_train_seq, dtype=torch.float32),
            torch.tensor(y_train_seq, dtype=torch.long),
        )
        val_ds = TensorDataset(
            torch.tensor(X_val_seq, dtype=torch.float32),
            torch.tensor(y_val_seq, dtype=torch.long),
        )
        train_loader = DataLoader(train_ds, batch_size=self.batch_size, shuffle=True, pin_memory=(self.device.type == "cuda"))
        val_loader = DataLoader(val_ds, batch_size=self.batch_size * 2, shuffle=False)

        counts = np.bincount(y_train_seq, minlength=self.num_classes).astype(np.float64)
        counts = np.maximum(counts, 1.0)
        weights = np.clip(np.sqrt(counts.sum() / (self.num_classes * counts)), 0.25, 10.0)
        criterion = nn.CrossEntropyLoss(
            weight=torch.tensor(weights, dtype=torch.float32, device=self.device)
        )
        optimizer = torch.optim.AdamW(self.net.parameters(), lr=self.lr, weight_decay=1e-4)
        scheduler = torch.optim.lr_scheduler.ReduceLROnPlateau(optimizer, mode="min", factor=0.5, patience=2)
        use_amp = self.device.type == "cuda"
        scaler = torch.amp.GradScaler("cuda", enabled=use_amp)

        best_val_loss = float("inf")
        best_state = None
        no_improve = 0

        for _ in range(self.epochs):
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

            val_loss, val_acc = self._eval_loader(val_loader, criterion, use_amp)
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

    def _eval_loader(self, loader: DataLoader, criterion: nn.Module, use_amp: bool) -> Tuple[float, float]:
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

    def predict_proba(self, X: np.ndarray, batch_size: int = 512) -> np.ndarray:
        """Accept either [N, seq_len, F] sequences or [N, F] flows (expanded via context window)."""
        if X.ndim == 2:
            # Build causal sliding window for flat flows
            padded = np.vstack([np.repeat(X[:1], self.seq_len - 1, axis=0), X]) if len(X) > 0 else X
            X_seq = np.stack(
                [padded[i : i + self.seq_len] for i in range(len(X))], axis=0
            ).astype(np.float32) if len(X) > 0 else np.empty((0, self.seq_len, self.num_features), dtype=np.float32)
        else:
            X_seq = X

        self.net.eval()
        probs_list: List[np.ndarray] = []
        with torch.no_grad():
            for i in range(0, len(X_seq), batch_size):
                xb = torch.tensor(X_seq[i : i + batch_size], dtype=torch.float32, device=self.device)
                logits = self.net(xb)
                probs_list.append(torch.softmax(logits, dim=1).cpu().numpy())
        return np.vstack(probs_list) if probs_list else np.empty((0, self.num_classes), dtype=np.float32)

    def predict(self, X: np.ndarray) -> np.ndarray:
        return np.argmax(self.predict_proba(X), axis=1)

    def save(self, directory: str | Path) -> Path:
        out_dir = Path(directory)
        out_dir.mkdir(parents=True, exist_ok=True)
        ckpt_path = out_dir / "lstm_model.pt"
        torch.save(
            {
                "state_dict": self.net.state_dict(),
                "config": {
                    "num_features": self.num_features,
                    "num_classes": self.num_classes,
                    "seq_len": self.seq_len,
                    "hidden_dim": self.hidden_dim,
                    "num_layers": self.num_layers,
                    "dropout": self.dropout,
                },
                "class_names": self.class_names_,
                "feature_names": self.feature_names_,
                "history": self.history_,
            },
            ckpt_path,
        )
        meta = {
            "model_type": "lstm",
            "num_features": self.num_features,
            "num_classes": self.num_classes,
            "seq_len": self.seq_len,
            "hidden_dim": self.hidden_dim,
            "num_layers": self.num_layers,
            "class_names": self.class_names_,
            "history": self.history_,
        }
        (out_dir / "metadata.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
        return ckpt_path

    @classmethod
    def load(cls, directory: str | Path, use_gpu: bool = True) -> "LSTMIDSModel":
        ckpt = torch.load(Path(directory) / "lstm_model.pt", map_location="cpu", weights_only=False)
        cfg = ckpt["config"]
        instance = cls(
            num_features=cfg["num_features"],
            num_classes=cfg["num_classes"],
            seq_len=cfg["seq_len"],
            hidden_dim=cfg["hidden_dim"],
            num_layers=cfg["num_layers"],
            dropout=cfg["dropout"],
            use_gpu=use_gpu,
        )
        instance.net.load_state_dict(ckpt["state_dict"])
        instance.net.to(instance.device)
        instance.class_names_ = ckpt.get("class_names", [])
        instance.feature_names_ = ckpt.get("feature_names", [])
        instance.history_ = ckpt.get("history", {})
        return instance
