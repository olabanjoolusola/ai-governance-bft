import threading
from pathlib import Path


class ReplayRegistry:
    def __init__(self, path: str):
        self.path = Path(path)
        self.lock = threading.Lock()

        self.path.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

    def _load_request_ids(self):
        if not self.path.exists():
            return set()

        return {
            line.strip()
            for line in self.path.read_text(
                encoding="utf-8"
            ).splitlines()
            if line.strip()
        }

    def reserve(self, request_id: str) -> bool:
        """
        Atomically reserve a request identifier.

        Returns True when the identifier is new.
        Returns False when it has already been used.
        """
        with self.lock:
            existing = self._load_request_ids()

            if request_id in existing:
                return False

            with self.path.open(
                "a",
                encoding="utf-8",
            ) as registry_file:
                registry_file.write(
                    request_id + "\n"
                )

            return True

    def contains(self, request_id: str) -> bool:
        with self.lock:
            return (
                request_id
                in self._load_request_ids()
            )

    def count(self) -> int:
        with self.lock:
            return len(
                self._load_request_ids()
            )
