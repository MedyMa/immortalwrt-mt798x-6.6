"""Verify application IDs and category anchors against Traffic's offline catalogue."""
import hashlib
import importlib.util
import os


IMPORTER = "/usr/share/traffic/unifi.py"


# Reference pairs checked against both the gateway statistics and the
# catalogue. A catalogue ID alone does not establish a category layout.
ANCHORS = {
    0: ("wechat", 106), 1: ("bittorrent series", 2), 3: ("icloud", 150),
    4: ("bilibili", 291), 5: ("imap4", 3), 6: ("facetime", 4),
    8: ("lol", 246), 9: ("dns", 61), 11: ("http proxy server", 68), 13: ("speedtest.net", 7),
    14: ("windows update", 9), 15: ("qq web messenger", 10),
    18: ("world wide web http", 63), 19: ("http protocol over tls ssl", 94),
    20: ("ssl/tls", 185), 24: ("rednote", 5), 28: ("deepseek", 11),
}


class Catalogue(dict):
    """Keep Traffic aliases out of the literal index used for category checks."""

    def __init__(self, names, aliases):
        super().__init__(names)
        self.aliases = aliases


def _revision():
    info = os.stat(IMPORTER)
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def catalogue(*, reuse=None):
    # Reuse the installed importer's size, ambiguity and replacement checks.
    # Do not import a module of the same name from a user's working directory.
    previous = reuse.pop("index", None) if reuse is not None else None
    try:
        version = _revision()
        if previous and previous[0] == version:
            _, source, cache, digest = previous
        else:
            spec = importlib.util.spec_from_file_location("traffic_unifi", IMPORTER)
            source = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(source)
            cache, digest = {}, None
        # Always reopen the catalogue. Traffic only reuses its index on an
        # exact byte match after validating the opened file and its path.
        previous_names = cache.get("names")
        status, names = source.load(cache=cache)
        if status == "ready" and names and version == _revision():
            raw = cache["raw"]
            if names is not previous_names or digest is None:
                aliases = getattr(source, "ALIASES", {})
                names = Catalogue(names, aliases if isinstance(aliases, dict) else {})
                cache["names"] = names
                digest = hashlib.sha256(raw).hexdigest()
            # Never retain a full-size (up to 4 MiB) catalogue.
            if reuse is not None and len(raw) <= 256 * 1024 and len(names) <= 4096:
                reuse["index"] = version, source, cache, digest
            return names, digest
    except (ImportError, OSError, AttributeError, TypeError, ValueError, KeyError, SyntaxError):
        pass
    return {}, None


def gateway_pair(names, ident):
    """Check the category of one ID already matched by the local name index."""
    if not ident or ident == names.get("unknown"):
        return None
    cat, code = divmod(ident, 65536)
    anchor = ANCHORS.get(cat)
    if (anchor and 0 < code < 65535
            and names.get(anchor[0]) == (cat << 16) + anchor[1]):
        return cat, code
