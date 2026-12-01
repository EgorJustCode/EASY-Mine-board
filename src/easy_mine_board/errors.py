"""Error types shared by the panel. Clients see a short code, never a traceback."""


class PanelError(Exception):
    def __init__(self, code: str, status: int = 400, **extra):
        super().__init__(code)
        self.code = code
        self.status = status
        self.extra = extra


class SecurityError(PanelError):
    def __init__(self, code: str = "forbidden", **extra):
        super().__init__(code, status=403, **extra)
