"""A trivial scanner used to exercise the job pipeline end to end. Safe to remove later."""

from typing import Any

from pts.scanners.base import Finding, Scanner, ScanResult, register


@register
class EchoScanner(Scanner):
    name = "echo"
    title = "Pipeline test"
    description = "Returns the target as a single finding. Makes no network calls."
    target_kind = "username"

    async def run(self, target: str, options: dict[str, Any]) -> ScanResult:
        started = self.now()
        return ScanResult(
            scanner=self.name,
            target=target,
            started_at=started,
            finished_at=self.now(),
            findings=[Finding(category="test", title="Echo", value=target)],
        )
