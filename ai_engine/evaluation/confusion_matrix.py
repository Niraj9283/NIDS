"""Confusion matrix utilities for multiclass and binary evaluation."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

import numpy as np
from sklearn.metrics import confusion_matrix


def build_confusion_matrix_payload(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    class_names: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Build JSON-serializable confusion matrix with explicit class labels."""
    labels_present = sorted(set(y_true.tolist()) | set(y_pred.tolist()))
    cm = confusion_matrix(y_true, y_pred, labels=labels_present)
    names = [
        class_names[i] if class_names and i < len(class_names) else str(i)
        for i in labels_present
    ]
    return {
        "labels": names,
        "matrix": cm.tolist(),
    }
