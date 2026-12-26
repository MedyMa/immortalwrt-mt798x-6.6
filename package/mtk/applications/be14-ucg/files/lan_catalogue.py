"""Read Traffic's offline catalogue only for local inspection or explicit DPI requests."""
import hashlib
import importlib.util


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


def catalogue():
    # Reuse the installed importer's size, ambiguity and replacement checks.
    # Do not import a module of the same name from a user's working directory.
    try:
        spec = importlib.util.spec_from_file_location("traffic_unifi", "/usr/share/traffic/unifi.py")
        source = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(source)
        cache = {}
        status, names = source.load(cache=cache)
        if status == "ready" and names:
            aliases = getattr(source, "ALIASES", {})
            index = Catalogue(names, aliases if isinstance(aliases, dict) else {})
            return index, hashlib.sha256(cache["raw"]).hexdigest()
    except (ImportError, OSError, AttributeError, TypeError, ValueError, KeyError, SyntaxError):
        pass
    return {}, None


def gateway_ids(names):
    """Allow only unique catalogue names in independently confirmed categories."""
    verified = {cat for cat, (name, code) in ANCHORS.items()
                if names.get(name) == (cat << 16) + code}
    pairs = {}
    for name, ident in names.items():
        if not ident or name == "unknown":
            continue
        cat, code = divmod(ident, 65536)
        if cat in verified and 0 < code < 65535:
            pairs[ident] = (cat, code)
    return pairs
