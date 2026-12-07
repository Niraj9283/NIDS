"""Deep Autoencoder for unsupervised/semi-supervised anomaly detection on benign traffic."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, List, Optional

import numpy as np
import torch
import torch.nn as nn
from sklearn.metrics import f1_score
from torch.utils.data import DataLoader, TensorDataset


class AutoencoderNet(nn.Module):
    """Symmetric deep autoencoder with bottleneck latent representation."""

    def __init__(self, input_dim: int, latent_dim: int = 16, dropout: float = 0.1) -> None:
        super().__init__()
        h1 = max(32, min(128, input_dim * 2))
        h2 = max(24, h1 // 2)
        self.encoder = nn.Sequential(
            nn.Linear(input_dim, h1),
            nn.LayerNorm(h1),
            nn.LeakyReLU(0.1),
            nn.Dropout(dropout),
            nn.Linear(h1, h2),
            nn.LayerNorm(h2),
            nn.LeakyReLU(0.1),
            nn.Linear(h2, latent_dim),
        )
        self.decoder = nn.Sequential(
            nn.Linear(latent_dim, h2),
            nn.LayerNorm(h2),
            nn.LeakyReLU(0.1),
            nn.Dropout(dropout),
            nn.Linear(h2, h1),
            nn.LayerNorm(h1),
            nn.LeakyReLU(0.1),
            nn.Linear(h1, input_dim),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        z = self.encoder(x)
        return self.decoder(z)


class AutoencoderAnomalyModel:
    """Autoencoder trained on normal traffic with validation-calibrated anomaly threshold."""

    def __init__(
        self,
        input_dim: int,
        latent_dim: int = 16,
        dropout: float = 0.1,
        lr: float = 1e-3,
        batch_size: int = 512,
        epochs: int = 25,
        patience: int = 5,
        use_gpu: bool = True,
    ) -> None:
        self.input_dim = input_dim
        self.latent_dim = latent_dim
        self.dropout = dropout
        self.lr = lr
        self.batch_size = batch_size
        self.epochs = epochs
        self.patience = patience
        self.device = torch.device("cuda" if (use_gpu and torch.cuda.is_available()) else "cpu")

        self.net = AutoencoderNet(input_dim=input_dim, latent_dim=latent_dim, dropout=dropout).to(self.device)
        self.threshold_: Optional[float] = None
        self.benign_error_p95_: Optional[float] = None
        self.benign_error_median_: Optional[float] = None
        self.calibration_info_: Dict[str, float] = {}
        self.feature_names_: List[str] = []
        self.history_: Dict[str, List[float]] = {"train_loss": [], "val_benign_loss": []}

    def fit(
        self,
        X_train_benign: np.ndarray,
        X_val: np.ndarray,
        y_val_binary: np.ndarray,
        feature_names: Optional[List[str]] = None,
        checkpoint_dir: Optional[str | Path] = None,
    ) -> "AutoencoderAnomalyModel":
        """Train solely on benign training traffic, then calibrate threshold on validation set."""
        self.feature_names_ = feature_names or [f"f_{i}" for i in range(self.input_dim)]
        X_val_benign = X_val[y_val_binary == 0]
        if len(X_val_benign) == 0:
            X_val_benign = X_val

        train_ds = TensorDataset(torch.tensor(X_train_benign, dtype=torch.float32))
        val_benign_ds = TensorDataset(torch.tensor(X_val_benign, dtype=torch.float32))
        train_loader = DataLoader(train_ds, batch_size=self.batch_size, shuffle=True)
        val_loader = DataLoader(val_benign_ds, batch_size=self.batch_size * 2, shuffle=False)

        criterion = nn.MSELoss()
        optimizer = torch.optim.AdamW(self.net.parameters(), lr=self.lr, weight_decay=1e-4)
        scheduler = torch.optim.lr_scheduler.ReduceLROnPlateau(optimizer, mode="min", factor=0.5, patience=2)

        best_loss = float("inf")
        best_state = None
        no_improve = 0

        for _ in range(self.epochs):
            self.net.train()
            train_sum = 0.0
            train_n = 0
            for (xb,) in train_loader:
                xb = xb.to(self.device)
                optimizer.zero_grad(set_to_none=True)
                recon = self.net(xb)
                loss = criterion(recon, xb)
                loss.backward()
                torch.nn.utils.clip_grad_norm_(self.net.parameters(), 1.0)
                optimizer.step()
                train_sum += float(loss.item()) * xb.size(0)
                train_n += xb.size(0)

            self.net.eval()
            val_sum = 0.0
            val_n = 0
            with torch.no_grad():
                for (xb,) in val_loader:
                    xb = xb.to(self.device)
                    recon = self.net(xb)
                    loss = criterion(recon, xb)
                    val_sum += float(loss.item()) * xb.size(0)
                    val_n += xb.size(0)

            val_loss = val_sum / max(1, val_n)
            scheduler.step(val_loss)
            self.history_["train_loss"].append(train_sum / max(1, train_n))
            self.history_["val_benign_loss"].append(val_loss)

            if val_loss < best_loss:
                best_loss = val_loss
                best_state = {k: v.detach().cpu().clone() for k, v in self.net.state_dict().items()}
                no_improve = 0
            else:
                no_improve += 1
                if no_improve >= self.patience:
                    break

        if best_state is not None:
            self.net.load_state_dict(best_state)

        self.calibrate_threshold(X_val, y_val_binary)
        if checkpoint_dir is not None:
            self.save(checkpoint_dir)
        return self

    def reconstruction_error(self, X: np.ndarray, batch_size: int = 1024) -> np.ndarray:
        self.net.eval()
        errors: List[np.ndarray] = []
        with torch.no_grad():
            for i in range(0, len(X), batch_size):
                xb = torch.tensor(X[i : i + batch_size], dtype=torch.float32, device=self.device)
                recon = self.net(xb)
                mse = torch.mean((xb - recon) ** 2, dim=1).cpu().numpy()
                errors.append(mse)
        return np.concatenate(errors) if errors else np.empty((0,), dtype=np.float32)

    def calibrate_threshold(self, X_val: np.ndarray, y_val_binary: np.ndarray) -> float:
        """Calibrate threshold using validation reconstruction error distribution."""
        errors = self.reconstruction_error(X_val)
        benign_errors = errors[y_val_binary == 0]
        if len(benign_errors) == 0:
            benign_errors = errors

        self.benign_error_median_ = float(np.median(benign_errors))
        self.benign_error_p95_ = float(np.quantile(benign_errors, 0.95))

        # Search quantile candidates on benign errors to maximize F1 on validation set
        if len(np.unique(y_val_binary)) > 1:
            candidates = np.quantile(benign_errors, np.linspace(0.80, 0.995, 40))
            best_thr = float(self.benign_error_p95_)
            best_f1 = -1.0
            for cand in candidates:
                preds = (errors >= cand).astype(np.int64)
                score = float(f1_score(y_val_binary, preds, zero_division=0))
                if score > best_f1:
                    best_f1 = score
                    best_thr = float(cand)
            self.threshold_ = best_thr
            self.calibration_info_ = {
                "calibrated_threshold": best_thr,
                "validation_f1_at_threshold": best_f1,
                "benign_p95_error": self.benign_error_p95_,
                "benign_median_error": self.benign_error_median_,
            }
        else:
            self.threshold_ = float(self.benign_error_p95_)
            self.calibration_info_ = {
                "calibrated_threshold": self.threshold_,
                "benign_p95_error": self.benign_error_p95_,
                "benign_median_error": self.benign_error_median_,
            }
        return self.threshold_

    def set_threshold(self, new_threshold: float) -> None:
        if new_threshold <= 0:
            raise ValueError("Anomaly threshold must be positive.")
        self.threshold_ = float(new_threshold)
        self.calibration_info_["calibrated_threshold"] = self.threshold_

    def anomaly_score(self, X: np.ndarray) -> np.ndarray:
        """Map reconstruction error to a bounded [0, 1] score relative to calibrated threshold."""
        if self.threshold_ is None or self.threshold_ <= 0:
            raise RuntimeError("Autoencoder threshold has not been calibrated.")
        errs = self.reconstruction_error(X)
        # Smooth logistic calibration centered at threshold: 0.5 at threshold
        ratio = errs / max(self.threshold_, 1e-9)
        scores = 1.0 / (1.0 + np.exp(-3.0 * (ratio - 1.0)))
        return np.clip(scores, 0.0, 1.0).astype(np.float32)

    def predict(self, X: np.ndarray) -> np.ndarray:
        if self.threshold_ is None:
            raise RuntimeError("Autoencoder threshold has not been calibrated.")
        return (self.reconstruction_error(X) >= self.threshold_).astype(np.int64)

    def save(self, directory: str | Path) -> Path:
        out_dir = Path(directory)
        out_dir.mkdir(parents=True, exist_ok=True)
        ckpt_path = out_dir / "autoencoder.pt"
        torch.save(
            {
                "state_dict": self.net.state_dict(),
                "config": {
                    "input_dim": self.input_dim,
                    "latent_dim": self.latent_dim,
                    "dropout": self.dropout,
                },
                "threshold": self.threshold_,
                "benign_error_p95": self.benign_error_p95_,
                "benign_error_median": self.benign_error_median_,
                "calibration_info": self.calibration_info_,
                "feature_names": self.feature_names_,
                "history": self.history_,
            },
            ckpt_path,
        )
        meta = {
            "model_type": "autoencoder",
            "input_dim": self.input_dim,
            "latent_dim": self.latent_dim,
            "threshold": self.threshold_,
            "calibration_info": self.calibration_info_,
            "history": self.history_,
        }
        (out_dir / "metadata.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
        return ckpt_path

    @classmethod
    def load(cls, directory: str | Path, use_gpu: bool = True) -> "AutoencoderAnomalyModel":
        ckpt = torch.load(Path(directory) / "autoencoder.pt", map_location="cpu", weights_only=False)
        cfg = ckpt["config"]
        instance = cls(
            input_dim=cfg["input_dim"],
            latent_dim=cfg["latent_dim"],
            dropout=cfg["dropout"],
            use_gpu=use_gpu,
        )
        instance.net.load_state_dict(ckpt["state_dict"])
        instance.net.to(instance.device)
        instance.threshold_ = ckpt.get("threshold")
        instance.benign_error_p95_ = ckpt.get("benign_error_p95")
        instance.benign_error_median_ = ckpt.get("benign_error_median")
        instance.calibration_info_ = ckpt.get("calibration_info", {})
        instance.feature_names_ = ckpt.get("feature_names", [])
        instance.history_ = ckpt.get("history", {})
        return instance
