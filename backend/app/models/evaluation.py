import uuid
from typing import List, Optional

from sqlalchemy import JSON, Boolean, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.base import Base, TimestampMixin


class Dataset(Base, TimestampMixin):
    """Manages datasets uploaded or registered for training and evaluation."""

    __tablename__ = "datasets"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    name: Mapped[str] = mapped_column(String(150), unique=True, nullable=False, index=True)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    source: Mapped[str] = mapped_column(String(120), default="uploaded", nullable=False)
    total_samples: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    label_counts: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    split_counts: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    validation_report: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    is_demo_dataset: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    samples: Mapped[List["DatasetSample"]] = relationship(
        "DatasetSample", back_populates="dataset", cascade="all, delete-orphan"
    )


class DatasetSample(Base, TimestampMixin):
    """Individual labeled prompt sample inside a Dataset."""

    __tablename__ = "dataset_samples"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    dataset_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("datasets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    text: Mapped[str] = mapped_column(Text, nullable=False)
    text_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    primary_label: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    labels: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    source_type: Mapped[str] = mapped_column(String(64), default="user_input", nullable=False)
    split: Mapped[str] = mapped_column(String(16), default="train", nullable=False, index=True)  # train | val | test

    dataset: Mapped["Dataset"] = relationship("Dataset", back_populates="samples")


class EvaluationRun(Base, TimestampMixin):
    """Stores actual benchmark and ablation evaluation metrics computed on real runs."""

    __tablename__ = "evaluation_runs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    run_name: Mapped[str] = mapped_column(String(160), nullable=False)
    dataset_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("datasets.id", ondelete="SET NULL"), nullable=True, index=True
    )
    split_evaluated: Mapped[str] = mapped_column(String(32), default="test", nullable=False)
    detector_mode: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    # rules_only | bert_only | prompt_guard_only | security_llm_only | panoptes_combined | ablation_*
    sample_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    accuracy: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    precision: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    recall: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    f1_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    false_positive_rate: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    false_negative_rate: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    attack_success_rate: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    avg_latency_ms: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    confusion_matrix: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    per_category_metrics: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    ablation_notes: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(String(32), default="completed", nullable=False)
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
