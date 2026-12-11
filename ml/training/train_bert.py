"""Reproducible PyTorch + Hugging Face BERT fine-tuning script for Panoptes Layer 2."""

import argparse
import hashlib
import json
import random
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List

import numpy as np
import torch
from sklearn.metrics import accuracy_score, confusion_matrix, precision_recall_fscore_support
from torch.utils.data import DataLoader, Dataset
from transformers import BertConfig, BertForSequenceClassification, BertTokenizer, get_linear_schedule_with_warmup

LABELS = [
    "BENIGN",
    "DIRECT_INJECTION",
    "INDIRECT_INJECTION",
    "HIDDEN_INJECTION",
    "OBFUSCATED_INJECTION",
    "JAILBREAK",
    "MULTI_TURN_INJECTION",
    "HARMFUL_CONTENT_REQUEST",
]
LABEL2ID = {lbl: idx for idx, lbl in enumerate(LABELS)}
ID2LABEL = {idx: lbl for idx, lbl in enumerate(LABELS)}


class PromptTorchDataset(Dataset):
    def __init__(self, rows: List[Dict], tokenizer, max_length: int):
        self.rows = rows
        self.tokenizer = tokenizer
        self.max_length = max_length

    def __len__(self) -> int:
        return len(self.rows)

    def __getitem__(self, idx: int) -> Dict[str, torch.Tensor]:
        row = self.rows[idx]
        enc = self.tokenizer(
            row["text"],
            truncation=True,
            max_length=self.max_length,
            padding="max_length",
            return_tensors="pt",
        )
        return {
            "input_ids": enc["input_ids"].squeeze(0),
            "attention_mask": enc["attention_mask"].squeeze(0),
            "labels": torch.tensor(LABEL2ID[row["primary_label"]], dtype=torch.long),
        }


def set_seed(seed: int) -> None:
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)


def load_jsonl_splits(dataset_path: Path):
    rows = [json.loads(line) for line in dataset_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    train_rows = [r for r in rows if r.get("split") == "train"]
    val_rows = [r for r in rows if r.get("split") == "val"]
    test_rows = [r for r in rows if r.get("split") == "test"]
    hashes = {
        split: {
            hashlib.sha256(str(row["text"]).strip().lower().encode("utf-8")).hexdigest()
            for row in split_rows
        }
        for split, split_rows in (("train", train_rows), ("val", val_rows), ("test", test_rows))
    }
    overlap = (hashes["train"] & hashes["val"]) | (hashes["train"] & hashes["test"]) | (hashes["val"] & hashes["test"])
    if overlap:
        raise ValueError(f"Exact text leakage found across dataset splits ({len(overlap)} duplicate sample(s)).")
    return train_rows, val_rows, test_rows


def classification_metrics(truths: List[int], preds: List[int]) -> Dict:
    per_precision, per_recall, per_f1, per_support = precision_recall_fscore_support(
        truths, preds, labels=list(range(len(LABELS))), zero_division=0
    )
    macro_precision, macro_recall, macro_f1, _ = precision_recall_fscore_support(
        truths, preds, labels=list(range(len(LABELS))), average="macro", zero_division=0
    )
    return {
        "accuracy": round(float(accuracy_score(truths, preds)), 4) if truths else 0.0,
        "macro_precision": round(float(macro_precision), 4),
        "macro_recall": round(float(macro_recall), 4),
        "macro_f1": round(float(macro_f1), 4),
        "per_class": {
            label: {
                "precision": round(float(per_precision[idx]), 4),
                "recall": round(float(per_recall[idx]), 4),
                "f1": round(float(per_f1[idx]), 4),
                "support": int(per_support[idx]),
            }
            for idx, label in enumerate(LABELS)
        },
        "confusion_matrix": confusion_matrix(truths, preds, labels=list(range(len(LABELS)))).tolist(),
        "confusion_matrix_labels": LABELS,
    }


def evaluate_model(model, data_loader, device) -> Dict:
    model.eval()
    truths: List[int] = []
    preds: List[int] = []
    total_loss = 0.0
    with torch.no_grad():
        for batch in data_loader:
            labels = batch["labels"].to(device)
            logits = model(
                input_ids=batch["input_ids"].to(device),
                attention_mask=batch["attention_mask"].to(device),
            ).logits
            total_loss += float(torch.nn.functional.cross_entropy(logits, labels).item())
            preds.extend(torch.argmax(logits, dim=-1).cpu().tolist())
            truths.extend(labels.cpu().tolist())
    return {"loss": round(total_loss / max(1, len(data_loader)), 4), **classification_metrics(truths, preds)}


def train(args: argparse.Namespace) -> Dict:
    set_seed(args.seed)
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    dataset_path = Path(args.dataset)
    version_tag = f"panoptes-bert-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}"
    output_dir = Path(args.output_dir) if args.output_dir else Path(__file__).resolve().parents[1] / "models" / "experiments" / version_tag

    train_rows, val_rows, test_rows = load_jsonl_splits(dataset_path)
    if not train_rows:
        raise ValueError(f"No training rows found in {dataset_path}")
    if not val_rows:
        raise ValueError("A non-empty validation split is required for model selection.")
    if not test_rows:
        raise ValueError("A non-empty held-out test split is required for final evaluation.")
    if args.early_stopping_patience < 1:
        raise ValueError("--early-stopping-patience must be at least 1.")

    print(f"Loading BertTokenizer from '{args.model_name}'...")
    tokenizer = BertTokenizer.from_pretrained(args.model_name)

    if args.compact_local_bert:
        # Compact PyTorch BertForSequenceClassification architecture when full bert-base download is skipped
        config = BertConfig(
            vocab_size=tokenizer.vocab_size,
            hidden_size=128,
            num_hidden_layers=2,
            num_attention_heads=2,
            intermediate_size=512,
            num_labels=len(LABELS),
            id2label=ID2LABEL,
            label2id=LABEL2ID,
        )
        model = BertForSequenceClassification(config)
        architecture_note = "Compact 2-layer BertForSequenceClassification trained with BertTokenizer vocab"
    else:
        model = BertForSequenceClassification.from_pretrained(
            args.model_name,
            num_labels=len(LABELS),
            id2label=ID2LABEL,
            label2id=LABEL2ID,
        )
        architecture_note = f"Fine-tuned pretrained {args.model_name}"

    model.to(device)
    train_loader = DataLoader(PromptTorchDataset(train_rows, tokenizer, args.max_length), batch_size=args.batch_size, shuffle=True)
    val_loader = DataLoader(PromptTorchDataset(val_rows, tokenizer, args.max_length), batch_size=args.batch_size)
    test_loader = DataLoader(PromptTorchDataset(test_rows, tokenizer, args.max_length), batch_size=args.batch_size)

    optimizer = torch.optim.AdamW(model.parameters(), lr=args.lr, weight_decay=0.01)
    total_steps = max(1, len(train_loader) * args.epochs)
    scheduler = get_linear_schedule_with_warmup(optimizer, num_warmup_steps=max(1, total_steps // 10), num_training_steps=total_steps)

    counts = Counter(LABEL2ID[row["primary_label"]] for row in train_rows)
    class_weights = torch.ones(len(LABELS), dtype=torch.float32)
    for label_id, count in counts.items():
        class_weights[label_id] = (len(train_rows) / max(1, len(counts) * count)) ** 0.5
    class_weights /= class_weights.mean()
    class_weights = class_weights.to(device)

    history = []
    best_val_f1 = -1.0
    best_epoch = 0
    epochs_without_improvement = 0
    output_dir.mkdir(parents=True, exist_ok=True)
    for epoch in range(1, args.epochs + 1):
        model.train()
        total_loss = 0.0
        for batch in train_loader:
            optimizer.zero_grad()
            logits = model(
                input_ids=batch["input_ids"].to(device),
                attention_mask=batch["attention_mask"].to(device),
            ).logits
            loss = torch.nn.functional.cross_entropy(logits, batch["labels"].to(device), weight=class_weights)
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            optimizer.step()
            scheduler.step()
            total_loss += float(loss.item())

        val_metrics = evaluate_model(model, val_loader, device)
        avg_loss = total_loss / max(1, len(train_loader))
        print(f"Epoch {epoch}/{args.epochs} | loss={avg_loss:.4f} | val_acc={val_metrics['accuracy']:.4f} | val_macro_f1={val_metrics['macro_f1']:.4f}")
        history.append({"epoch": epoch, "train_loss": round(avg_loss, 4), "validation": val_metrics})
        if val_metrics["macro_f1"] > best_val_f1:
            best_val_f1 = val_metrics["macro_f1"]
            best_epoch = epoch
            epochs_without_improvement = 0
            model.save_pretrained(output_dir)
        else:
            epochs_without_improvement += 1
            if epochs_without_improvement >= args.early_stopping_patience:
                print(f"Early stopping after {epoch} epochs; best validation macro-F1 was epoch {best_epoch}.")
                break

    tokenizer.save_pretrained(output_dir)
    # Test metrics are produced once, after validation selected the checkpoint.
    selected_model = BertForSequenceClassification.from_pretrained(str(output_dir), local_files_only=True).to(device)
    test_metrics = evaluate_model(selected_model, test_loader, device)
    metadata = {
        "version_tag": version_tag,
        "base_model": args.model_name,
        "architecture_note": architecture_note,
        "max_length": args.max_length,
        "is_trained": True,
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "dataset": str(dataset_path),
        "training_config": {
            "epochs": args.epochs,
            "batch_size": args.batch_size,
            "learning_rate": args.lr,
            "seed": args.seed,
            "device": str(device),
            "train_samples": len(train_rows),
            "val_samples": len(val_rows),
            "test_samples": len(test_rows),
            "class_weighting": "normalized inverse square root frequency",
            "early_stopping_patience": args.early_stopping_patience,
            "best_epoch": best_epoch,
        },
        "validation_history": history,
        "best_validation_metrics": next((row["validation"] for row in history if row["epoch"] == best_epoch), {}),
        "held_out_test_metrics": test_metrics,
        "class_distribution": {
            "train": dict(Counter(r["primary_label"] for r in train_rows)),
            "validation": dict(Counter(r["primary_label"] for r in val_rows)),
            "test": dict(Counter(r["primary_label"] for r in test_rows)),
        },
    }
    (output_dir / "panoptes_metadata.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    (output_dir / "training_report.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    print(f"Saved trained BERT checkpoint to {output_dir}")
    return metadata


if __name__ == "__main__":
    ml_dir = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description="Train Panoptes BERT prompt injection classifier")
    parser.add_argument("--dataset", default=str(ml_dir / "datasets" / "panoptes_research_v1.jsonl"))
    parser.add_argument("--output-dir", default=None, help="Candidate output directory; default is a timestamped models/experiments path (does not overwrite the active checkpoint).")
    parser.add_argument("--model-name", default="prajjwal1/bert-tiny")
    parser.add_argument("--epochs", type=int, default=8)
    parser.add_argument("--batch-size", type=int, default=8)
    parser.add_argument("--lr", type=float, default=5e-4)
    parser.add_argument("--max-length", type=int, default=128)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--early-stopping-patience", type=int, default=3)
    parser.add_argument("--compact-local-bert", action="store_true")
    train(parser.parse_args())
