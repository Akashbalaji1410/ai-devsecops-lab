"""Read-only bounded repository discovery for actual Gitleaks/Trivy snapshots."""
import base64
import binascii
import urllib.parse
from fastapi import HTTPException
import github_connect as github
import gitlab_connect as gitlab

MAX_FILES=12
MAX_BYTES=48000
MAX_TOTAL=240000
MAX_ATTEMPTS=30

def safe_path(path):
    if not isinstance(path,str) or not path or len(path)>260 or path.startswith("/") or "\\" in path or ":" in path:
        return False
    parts=path.split("/")
    if len(parts)>12 or any(not p or p in (".","..",".git",".svn") for p in parts):
        return False
    return not any(p.startswith(".") and p not in (".github",".gitlab-ci.yml",".gitignore") for p in parts)

def priority(path):
    name=path.rsplit("/",1)[-1].lower()
    if name in ("requirements.txt","package-lock.json","poetry.lock","pipfile.lock","pnpm-lock.yaml","yarn.lock","composer.lock","go.sum","cargo.lock","pom.xml","build.gradle","cyclonedx.json","sbom.json"):
        tier=0
    elif name in ("dockerfile","docker-compose.yml","docker-compose.yaml","compose.yml","compose.yaml",".gitlab-ci.yml") or name.endswith(".tf"):
        tier=1
    elif path.startswith(".github/workflows/"):
        tier=2
    elif name in ("pyproject.toml","package.json","requirements-dev.txt","setup.py","setup.cfg","go.mod","cargo.toml"):
        tier=3
    elif name.endswith((".py",".js",".jsx",".ts",".tsx",".go",".java",".rb",".sh",".ps1")):
        tier=4
    elif name.endswith((".yaml",".yml",".json",".toml",".xml",".properties",".txt",".md",".tfvars",".hcl")):
        tier=5
    else:
        tier=6
    return tier,path.count("/"),path

def source_files(provider,token,repo):
    branch=repo.get("default_branch")
    if not branch:
        raise HTTPException(422,"The selected repository has no default branch. Commit and push files before scanning.")
    if provider=="github":
        owner,name=repo["full_name"].split("/",1)
        prefix="/repos/"+urllib.parse.quote(owner,safe="")+"/"+urllib.parse.quote(name,safe="")
        tree=github.provider_get(prefix+"/git/trees/"+urllib.parse.quote(branch,safe="")+"?recursive=1",token,missing_ok=True)
        if not isinstance(tree,dict) or not isinstance(tree.get("tree"),list):
            raise HTTPException(422,"Could not read the GitHub file tree. Confirm the GitHub App has Contents: Read-only permission for this repository.")
        candidates=[n["path"] for n in tree["tree"] if isinstance(n,dict) and n.get("type")=="blob" and
                    safe_path(n.get("path")) and (n.get("size") is None or 0<int(n["size"])<=MAX_BYTES)]
        def get(path):
            url=prefix+"/contents/"+"/".join(urllib.parse.quote(p,safe="") for p in path.split("/"))
            return github.provider_get(url+"?ref="+urllib.parse.quote(branch,safe=""),token,missing_ok=True)
    else:
        pid=str(repo["id"])
        entries=[]
        for page in range(1,4):
            page_items=gitlab.api_get("/projects/"+pid+"/repository/tree?recursive=true&per_page=100&page="+str(page),token)
            if not isinstance(page_items,list):
                raise HTTPException(422,"Could not read GitLab repository files. Confirm repository read access.")
            entries.extend(page_items)
            if len(page_items)<100:break
        candidates=[n["path"] for n in entries if isinstance(n,dict) and n.get("type")=="blob" and safe_path(n.get("path"))]
        def get(path):
            return gitlab.api_get("/projects/"+pid+"/repository/files/"+urllib.parse.quote(path,safe="")+
                                  "?ref="+urllib.parse.quote(branch,safe=""),token)
    candidates=sorted(set(candidates),key=priority)
    eligible=len(candidates)
    if not candidates:
        raise HTTPException(422,"No eligible files on the repository's default branch. It may be empty or contain only binary files, submodules, or unsupported hidden paths. Try a synthetic repository with a Dockerfile, requirements.txt, or Python file.")
    cache={}
    total=0
    for path in candidates[:MAX_ATTEMPTS]:
        if len(cache)>=MAX_FILES:break
        try:
            data=get(path)
        except HTTPException as exc:
            if exc.status_code in (403,404):continue
            raise
        if not isinstance(data,dict) or data.get("encoding")!="base64":
            continue
        try:
            # GitHub Content API inserts line breaks in base64; remove them first.
            content=data.get("content","")
            if not isinstance(content,str):continue
            raw=base64.b64decode("".join(content.split()),validate=True)
        except (TypeError,ValueError,binascii.Error):
            continue
        if not raw or len(raw)>MAX_BYTES or total+len(raw)>MAX_TOTAL or b"\x00" in raw:
            continue
        cache[path]={"encoding":"base64","content":base64.b64encode(raw).decode("ascii")}
        total+=len(raw)
    if not cache:
        raise HTTPException(422,"The repository has files, but none of the first 30 eligible paths could be fetched as supported text. Verify Contents: Read-only access, the default branch, and the 48 KB per-file limit. Try a synthetic repository with a small Python file.")
    return list(cache),eligible,lambda path:cache[path]
