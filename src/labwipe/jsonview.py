def mapping(value: object, *path: str) -> dict[str, object]:
    """The dict found by following path, or an empty dict."""
    for key in path:
        value = value.get(key) if isinstance(value, dict) else None
    return {str(k): v for k, v in value.items()} if isinstance(value, dict) else {}


def sequence(value: object, *path: str) -> list[object]:
    for key in path:
        value = value.get(key) if isinstance(value, dict) else None
    return list(value) if isinstance(value, list) else []


def text(value: object, *path: str) -> str:
    for key in path:
        value = value.get(key) if isinstance(value, dict) else None
    return value if isinstance(value, str) else ""
