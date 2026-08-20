"""21 CFR Part 11 and ALCOA+ compliant immutable audit trail with cryptographic hash chaining."""

import hashlib
import json
import os
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import List, Dict, Any, Optional, Union
from pydantic import BaseModel, Field, ConfigDict

from src.config import config


class AuditActionType(str, Enum):
    INGEST_MASTER_DATA = "INGEST_MASTER_DATA"
    SHACL_VALIDATION = "SHACL_VALIDATION"
    CHANGE_REQUEST_SUBMITTED = "CHANGE_REQUEST_SUBMITTED"
    IMPACT_ASSESSMENT_EXECUTED = "IMPACT_ASSESSMENT_EXECUTED"
    AGENT_REASONING_STEP = "AGENT_REASONING_STEP"
    CHANGE_REQUEST_APPROVED = "CHANGE_REQUEST_APPROVED"
    RE_QUALIFICATION_PLAN_GENERATED = "RE_QUALIFICATION_PLAN_GENERATED"
    ELECTRONIC_SIGNATURE_APPLIED = "ELECTRONIC_SIGNATURE_APPLIED"


class AuditRecord(BaseModel):
    """Immutable 21 CFR Part 11 Audit Trail Record with cryptographic link."""
    model_config = ConfigDict(use_enum_values=True)

    sequence_num: int
    timestamp_utc: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    operator_id: str
    action_type: AuditActionType
    entity_id: str
    justification: Optional[str] = None
    signature: Optional[str] = None
    prev_hash: str
    payload_hash: str
    record_hash: str
    metadata: Dict[str, Any] = Field(default_factory=dict)

    @classmethod
    def compute_payload_hash(cls, payload: Dict[str, Any]) -> str:
        """Compute SHA-256 hash of structured payload data."""
        serialized = json.dumps(payload, sort_keys=True, default=str)
        return hashlib.sha256(serialized.encode("utf-8")).hexdigest()

    @classmethod
    def compute_record_hash(
        cls,
        sequence_num: int,
        timestamp_utc: str,
        operator_id: str,
        action_type: Any,
        entity_id: str,
        justification: Optional[str],
        signature: Optional[str],
        prev_hash: str,
        payload_hash: str,
    ) -> str:
        """Compute overall SHA-256 block hash for chain integrity."""
        act_str = action_type.value if hasattr(action_type, "value") else str(action_type)
        just_str = justification or ""
        sig_str = signature or ""
        block_str = f"{sequence_num}|{timestamp_utc}|{operator_id}|{act_str}|{entity_id}|{just_str}|{sig_str}|{prev_hash}|{payload_hash}"
        return hashlib.sha256(block_str.encode("utf-8")).hexdigest()


class AuditLogger:
    """Manages immutable append-only audit trail and integrity verification."""

    GENESIS_HASH = "0" * 64

    def __init__(self, log_path: Optional[Path] = None):
        self.log_path = Path(log_path or config.AUDIT_LOG_PATH)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self.records: List[AuditRecord] = []
        self._load_existing_records()

    def _load_existing_records(self):
        """Read and cache existing audit trail from file."""
        self.records = []
        if self.log_path.exists():
            with open(self.log_path, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if line:
                        data = json.loads(line)
                        self.records.append(AuditRecord(**data))

    @property
    def last_hash(self) -> str:
        """Get the hash of the latest record or genesis hash."""
        if self.records:
            return self.records[-1].record_hash
        return self.GENESIS_HASH

    @property
    def next_sequence_num(self) -> int:
        return len(self.records) + 1

    def log_event(
        self,
        action_type: Union[AuditActionType, str],
        entity_id: str,
        operator_id: Optional[str] = None,
        justification: Optional[str] = None,
        signature: Optional[str] = None,
        payload: Optional[Dict[str, Any]] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> AuditRecord:
        """Create, hash, and persist an immutable ALCOA+ audit trail entry."""
        seq = self.next_sequence_num
        ts = datetime.now(timezone.utc).isoformat()
        op_id = operator_id or config.DEFAULT_OPERATOR_ID
        payload_data = payload or {}
        payload_h = AuditRecord.compute_payload_hash(payload_data)
        prev_h = self.last_hash
        act_val = action_type.value if hasattr(action_type, "value") else str(action_type)

        rec_h = AuditRecord.compute_record_hash(
            sequence_num=seq,
            timestamp_utc=ts,
            operator_id=op_id,
            action_type=act_val,
            entity_id=entity_id,
            justification=justification,
            signature=signature,
            prev_hash=prev_h,
            payload_hash=payload_h,
        )

        record = AuditRecord(
            sequence_num=seq,
            timestamp_utc=ts,
            operator_id=op_id,
            action_type=act_val,
            entity_id=entity_id,
            justification=justification,
            signature=signature,
            prev_hash=prev_h,
            payload_hash=payload_h,
            record_hash=rec_h,
            metadata=metadata or payload_data,
        )

        self.records.append(record)
        with open(self.log_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(record.model_dump()) + "\n")

        return record

    def verify_integrity(self) -> Dict[str, Any]:
        """Verify cryptographic chain continuity and tamper-evidence across all records."""
        if not self.records:
            return {"valid": True, "total_records": 0, "status": "Empty audit trail"}

        expected_prev_hash = self.GENESIS_HASH
        for idx, rec in enumerate(self.records):
            # 1. Check sequence
            if rec.sequence_num != idx + 1:
                return {
                    "valid": False,
                    "error": f"Sequence break at index {idx}: expected {idx + 1}, found {rec.sequence_num}",
                    "failed_record": rec.model_dump(),
                }

            # 2. Check previous hash continuity
            if rec.prev_hash != expected_prev_hash:
                return {
                    "valid": False,
                    "error": f"Hash chain broken at sequence {rec.sequence_num}: expected prev {expected_prev_hash}, got {rec.prev_hash}",
                    "failed_record": rec.model_dump(),
                }

            # 3. Check payload hash consistency
            if rec.metadata:
                expected_payload_hash = AuditRecord.compute_payload_hash(rec.metadata)
                if expected_payload_hash != rec.payload_hash:
                    return {
                        "valid": False,
                        "error": f"Tampered payload metadata at sequence {rec.sequence_num}: payload hash mismatch",
                        "failed_record": rec.model_dump(),
                    }

            # 4. Check record hash recalculation
            computed_hash = AuditRecord.compute_record_hash(
                sequence_num=rec.sequence_num,
                timestamp_utc=rec.timestamp_utc,
                operator_id=rec.operator_id,
                action_type=rec.action_type,
                entity_id=rec.entity_id,
                justification=rec.justification,
                signature=rec.signature,
                prev_hash=rec.prev_hash,
                payload_hash=rec.payload_hash,
            )
            if computed_hash != rec.record_hash:
                return {
                    "valid": False,
                    "error": f"Tampered record at sequence {rec.sequence_num}: hash mismatch",
                    "failed_record": rec.model_dump(),
                }

            expected_prev_hash = rec.record_hash

        return {
            "valid": True,
            "total_records": len(self.records),
            "latest_hash": self.last_hash,
            "status": "All 21 CFR Part 11 cryptographic hashes verified successfully.",
        }
