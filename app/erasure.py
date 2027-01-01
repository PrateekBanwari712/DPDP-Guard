from app.ledger import Ledger
from app.vault import Vault


class ErasureOrchestrator:
    def __init__(self, vault: Vault, ledger: Ledger):
        self.vault = vault
        self.ledger = ledger

    def erase(self, user_id: str) -> dict:
        deleted_tokens = self.vault.delete_for_user(user_id)
        receipt = self.ledger.append("erase", user_id, {"deleted_tokens": deleted_tokens})
        return {"user_id": user_id, "deleted_tokens": deleted_tokens, "receipt": receipt}
