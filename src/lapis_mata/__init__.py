from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("lapis-mata")
except PackageNotFoundError:  # pragma: no cover
    __version__ = "0.0.0+unknown"

__all__ = ["__version__"]
