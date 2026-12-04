"""CRYPTIC Computation Procedures & Policy (CCPP).

Shared policy boundary for data handling and governed computation.
"""
from .policy import (
    CCPPContext, CCPPError, CCPPReceiptVerifier, EncryptedObject, InverseAdmission,
    append_policy_receipt, decrypt_object, encrypt_object,
    evaluate_inverse_admission, make_receipt_reference, verify_policy_ledger,
)

__all__ = [
    "CCPPContext", "CCPPError", "CCPPReceiptVerifier", "EncryptedObject", "InverseAdmission",
    "append_policy_receipt", "decrypt_object", "encrypt_object",
    "evaluate_inverse_admission", "make_receipt_reference", "verify_policy_ledger",
    "CCPPSentinel", "CCPPActionGate", "CCPPAtlasIndexGate", "CCPPGODStageGate",
    "CCPPMemoryPromotionGate", "CCPPOrchestratorGate", "CCPPTDOCArtifactGate",
]

from .sentinel import CCPPSentinel

from .gates import (
    CCPPActionGate, CCPPAtlasIndexGate, CCPPGODStageGate,
    CCPPMemoryPromotionGate, CCPPOrchestratorGate, CCPPTDOCArtifactGate,
)
