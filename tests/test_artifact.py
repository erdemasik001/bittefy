import base64
import hashlib
import os

import pytest

from bittefy.artifact.digest import (
    canonical_value,
    hash_remote_files,
    make_digest,
    select_files,
    sha256_file,
    taoverse_dir_hash,
    taoverse_secure_hash,
    walk_order,
)
from bittefy.artifact.fetch import ArtifactMissing, HFSource, RemoteFile, UnpinnedReference
from bittefy.models import SourceRef

from .fakes import FakeHub

SHA = "a" * 40
REF = SourceRef("hf", "ns/model", SHA)


# --- taoverse oracle --------------------------------------------------------
# Verbatim logic of macrocosm-os/taoverse storage/disk/utils.py (get_hash_of_file,
# get_hash_of_directory), run over real files on disk. Our manifest-based
# reimplementation must agree with it.

def _taoverse_file_hash(path):
    h = hashlib.sha256()
    with open(path, "rb") as fp:
        while True:
            data = fp.read(64 * 1024)
            if not data:
                break
            h.update(data)
    return base64.b64encode(h.digest()).decode("utf-8")


def _taoverse_dir_hash(path):
    dir_hash = hashlib.sha256()
    for cur_path, dirnames, filenames in os.walk(path):
        dirnames.sort()
        for filename in sorted(filenames):
            dir_hash.update(_taoverse_file_hash(os.path.join(cur_path, filename)).encode())
    return base64.b64encode(dir_hash.digest()).decode("utf-8")


TREE = {
    "z_root.json": b"{}",          # a root file that sorts after the "a/" directory
    "config.json": b'{"x": 1}',
    "a/w2.bin": b"2" * 1000,
    "a/w1.bin": b"1" * 1000,
    "a/b/deep.txt": b"deep",
    "c/x": b"x",
}


def test_walk_order_matches_os_walk(tmp_path):
    for p, data in TREE.items():
        (tmp_path / p).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / p).write_bytes(data)
    expected = []
    for cur, dirnames, filenames in os.walk(tmp_path):
        dirnames.sort()
        expected += [os.path.relpath(os.path.join(cur, f), tmp_path) for f in sorted(filenames)]
    assert walk_order(TREE) == expected
    assert walk_order(TREE) != sorted(TREE)  # the difference matters


def test_taoverse_dir_hash_matches_reference(tmp_path):
    for p, data in TREE.items():
        (tmp_path / p).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / p).write_bytes(data)
    manifest = [(p, hashlib.sha256(d).hexdigest()) for p, d in TREE.items()]
    assert taoverse_dir_hash(manifest) == _taoverse_dir_hash(tmp_path)


def test_taoverse_secure_hash_known_value():
    # Real SN37 commitment: Grayx/jpii_11 by 5CAxAU..., dir hash measured in Phase 0.
    dir_hash = "ArBiQ1domFqENTtS+2uYzyGfr9X4Sq2MLZs7UcLNfU0="
    hotkey = "5CAxAUyJU6RyDshy1LLQQdYjDKEZzNDx3JGq1eZNYMXJ1PbV"
    assert taoverse_secure_hash(dir_hash, hotkey) == "GLlzjzpAFLhk7rlfEx/JcDC0FE/I2WBNdeCakmh446Y="


# --- canonical digest -------------------------------------------------------

def test_canonical_digest_is_order_independent_and_path_sensitive():
    a = [("x", "1" * 64), ("y", "2" * 64)]
    assert canonical_value(a) == canonical_value(list(reversed(a)))
    assert canonical_value(a) != canonical_value([("renamed", "1" * 64), ("y", "2" * 64)])
    expected = hashlib.sha256(f"x\0{'1' * 64}\ny\0{'2' * 64}\n".encode()).hexdigest()
    assert canonical_value(a) == expected


def test_make_digest():
    d = make_digest({"b": ("2" * 64, 5), "a": ("1" * 64, 7)}, mode="download", file_set="all")
    assert d.manifest == (("a", "1" * 64), ("b", "2" * 64))
    assert (d.file_count, d.total_bytes, d.algo) == (2, 12, "sha256")


def test_sha256_file(tmp_path):
    p = tmp_path / "f"
    p.write_bytes(b"abc" * 1_000_000)
    assert sha256_file(p) == hashlib.sha256(b"abc" * 1_000_000).hexdigest()


# --- file selection & hashing -----------------------------------------------

FILES = [RemoteFile("README.md", 3, None), RemoteFile(".gitattributes", 3, None),
         RemoteFile("config.json", 3, None), RemoteFile("model.safetensors", 9, "f" * 64)]


def test_select_files():
    assert [f.path for f in select_files(FILES, REF, "taoverse")] == ["config.json", "model.safetensors"]
    assert len(select_files(FILES, REF, "all")) == 4
    one = SourceRef("hf", "ns/model", SHA, path="config.json")
    assert [f.path for f in select_files(FILES, one, "all")] == ["config.json"]
    with pytest.raises(ArtifactMissing):
        select_files(FILES, SourceRef("hf", "ns/model", SHA, path="gone.gguf"), "all")


def test_metadata_mode_downloads_only_non_lfs():
    hub = FakeHub({("ns/model", SHA): {"config.json": b"{}", "w.bin": b"W" * 100}}, lfs=frozenset({"w.bin"}))
    out = hash_remote_files(hub, REF, hub.list_files(REF), mode="metadata")
    assert hub.downloaded == ["config.json"]
    assert out["w.bin"] == (hashlib.sha256(b"W" * 100).hexdigest(), 100)


def test_download_mode_rehashes_everything(tmp_path):
    hub = FakeHub({("ns/model", SHA): {"config.json": b"{}", "w.bin": b"W"}}, lfs=frozenset({"w.bin"}))
    hash_remote_files(hub, REF, hub.list_files(REF), mode="download", workdir=tmp_path)
    assert sorted(hub.downloaded) == ["config.json", "w.bin"]
    assert (tmp_path / SHA / "w.bin").exists()  # kept because workdir was given


def test_unpinned_is_refused_before_any_request():
    hub = FakeHub({})
    for rev in ("main", None, "abc123"):
        with pytest.raises(UnpinnedReference):
            hub.list_files(SourceRef("hf", "ns/model", rev))
    assert hub.listed == []


# --- HFSource error mapping (fake HfApi, no network) -------------------------

class _Resp:
    status_code = 404
    headers: dict = {}
    request = None
    url = "https://huggingface.co"

    def json(self):
        return {}


class _Info:
    def __init__(self, sha, siblings):
        self.sha, self.siblings = sha, siblings


class _Sibling:
    def __init__(self, name, size, lfs_sha=None):
        self.rfilename, self.size = name, size
        self.lfs = type("L", (), {"sha256": lfs_sha})() if lfs_sha else None


def _api(behaviour):
    return type("Api", (), {"model_info": lambda self, repo, **kw: behaviour(repo, **kw)})()


def test_hfsource_maps_siblings():
    api = _api(lambda repo, **kw: _Info(kw["revision"], [_Sibling("a.gguf", 9, "e" * 64), _Sibling("b", 1)]))
    files = HFSource(api=api, downloader=lambda *a, **k: None).list_files(REF)
    assert files == [RemoteFile("a.gguf", 9, "e" * 64), RemoteFile("b", 1, None)]


@pytest.mark.parametrize("name", ["RepositoryNotFoundError", "RevisionNotFoundError", "GatedRepoError"])
def test_hfsource_maps_missing(name):
    from huggingface_hub import errors

    exc_type = getattr(errors, name)

    def raise_(repo, **kw):
        raise exc_type("gone", response=_Resp())

    with pytest.raises(ArtifactMissing, match=name):
        HFSource(api=_api(raise_), downloader=lambda *a, **k: None).list_files(REF)


def test_hfsource_rejects_resolution_to_another_commit():
    api = _api(lambda repo, **kw: _Info("b" * 40, []))
    with pytest.raises(ArtifactMissing, match="different commit"):
        HFSource(api=api, downloader=lambda *a, **k: None).list_files(REF)


def test_hfsource_never_fetches_unpinned():
    calls = []
    api = _api(lambda repo, **kw: calls.append(repo))
    with pytest.raises(UnpinnedReference):
        HFSource(api=api, downloader=lambda *a, **k: calls.append("dl")).list_files(SourceRef("hf", "a/b", "main"))
    assert calls == []


def test_hfsource_retries_transient_download_errors():
    calls, sleeps = [], []

    def flaky(repo, path, **kw):
        calls.append(path)
        if len(calls) < 3:
            raise RuntimeError("CAS Client Error: error decoding response body")
        return "/tmp/file"

    src = HFSource(api=_api(lambda *a, **k: None), downloader=flaky, sleep=sleeps.append)
    assert str(src.fetch_file(REF, "w.gguf", __import__("pathlib").Path("/tmp"))) == "/tmp/file"
    assert len(calls) == 3 and sleeps == [2.0, 4.0]


def test_hfsource_gives_up_with_fetch_failed():
    from bittefy.artifact.fetch import FetchFailed

    def down(repo, path, **kw):
        raise ConnectionError("reset")

    src = HFSource(api=_api(lambda *a, **k: None), downloader=down, attempts=2, sleep=lambda s: None)
    with pytest.raises(FetchFailed, match="after 2 attempts"):
        src.fetch_file(REF, "w.gguf", __import__("pathlib").Path("/tmp"))


def test_hfsource_does_not_retry_not_found():
    from huggingface_hub import errors

    calls = []

    def gone(repo, **kw):
        calls.append(1)
        raise errors.RepositoryNotFoundError("gone", response=_Resp())

    with pytest.raises(ArtifactMissing):
        HFSource(api=_api(gone), downloader=lambda *a, **k: None, sleep=lambda s: None).list_files(REF)
    assert calls == [1]
