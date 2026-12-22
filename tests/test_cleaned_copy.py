import subprocess

from conftest import csrf_from, login
from test_metadata import needs_exiftool, tiny_png

from pts.web.files import cleaned_name


def test_cleaned_name():
    assert cleaned_name("holiday photo.JPG", "/data/uploads/abc.JPG") == "holiday photo-cleaned.JPG"
    assert cleaned_name('a"b/c.png', "/x/1.png") == "c-cleaned.png"
    assert cleaned_name("", "/x/1.pdf") == "1-cleaned.pdf"


def _upload(client, path):
    page = client.get("/scans/new")
    with path.open("rb") as fh:
        r = client.post(
            "/scans",
            data={"csrf": csrf_from(page.text), "scanner": "metadata", "purpose": "check"},
            files={"file": ("my photo.png", fh, "image/png")},
            follow_redirects=False,
        )
    assert r.status_code == 303, r.text
    return r.headers["location"]


@needs_exiftool
def test_download_cleaned_copy(make_client, run_jobs_inline, tmp_path):
    client = make_client()
    login(client)
    img = tmp_path / "photo.png"
    tiny_png(img)
    subprocess.run(
        ["exiftool", "-q", "-overwrite_original", "-XMP-dc:Creator=Jane Doe", str(img)], check=True
    )
    scan_url = _upload(client, img)
    page = client.get(scan_url).text
    assert "Download cleaned copy" in page and "Jane Doe" in page

    r = client.get(scan_url + "/cleaned")
    assert r.status_code == 200
    assert "my%20photo-cleaned.png" in r.headers["content-disposition"]
    assert r.content.startswith(b"\x89PNG") and b"Jane Doe" not in r.content
    assert b"Jane Doe" in img.read_bytes()


def test_cleaned_copy_only_for_own_metadata_scans(make_client, run_jobs_inline):
    client = make_client()
    login(client)
    job = client.post("/api/scans", json={"scanner": "echo", "target": "jo", "purpose": "p"}).json()
    assert client.get(f"/scans/{job['id']}/cleaned").status_code == 404
    assert "Download cleaned copy" not in client.get(f"/scans/{job['id']}").text
    assert client.get("/scans/00000000-0000-0000-0000-000000000000/cleaned").status_code == 404
