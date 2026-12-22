"""Pure synthetic product responses. No transport or external targets."""
from dataclasses import dataclass


@dataclass(frozen=True)
class OfflineAdapter:
    product: str
    effect: str
    compensation: str

    def simulate(self, timeout: bool, unavailable: bool) -> dict:
        status = "timeout" if timeout else "failed" if unavailable else "simulated"
        receipt = dict(product=self.product, status=status)
        if status == "simulated":
            receipt.update(effect=self.effect, compensation=self.compensation)
        return receipt


ADAPTERS = {
    "simulate_host_isolation": OfflineAdapter("Lab EDR", "isolate", "release"),
    "simulate_account_disable": OfflineAdapter("Lab IAM", "disable", "enable"),
    "simulate_source_ip_block": OfflineAdapter("Lab Firewall", "block", "unblock"),
    "local_case": OfflineAdapter("Local", "open", "void"),
    "notification_draft": OfflineAdapter("Local", "draft", "void"),
    "simulate_failure": OfflineAdapter("Fault", "", ""),
}
