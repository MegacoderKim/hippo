use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

const ROOTFS_META_FILE: &str = ".hippo-rootfs.json";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OciImageRef {
    pub registry: String,
    pub repository: String,
    pub reference: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StagedRootfs {
    pub name: String,
    pub path: PathBuf,
    pub source: String,
    pub arch: String,
    pub layers_extracted: usize,
    pub created_unix_secs: u64,
}

impl OciImageRef {
    /// Parses an OCI image reference such as `alpine:3.21`, `debian`, `org/app:v1`,
    /// `ghcr.io/megacoderkim/hippo-linux-dev:latest`, or `ghcr.io/org/img@sha256:...`.
    pub fn parse(raw: &str) -> io::Result<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed
                .chars()
                .any(|c| c.is_whitespace() || c == ';' || c == '|' || c == '&' || c == '$')
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid OCI image reference '{raw}'"),
            ));
        }

        let (name_part, reference) = if let Some((l, d)) = trimmed.split_once('@') {
            (l, d.to_string())
        } else {
            let last_slash = trimmed.rfind('/').unwrap_or(0);
            if let Some(colon_rel) = trimmed[last_slash..].rfind(':') {
                let colon_idx = last_slash + colon_rel;
                (&trimmed[..colon_idx], trimmed[colon_idx + 1..].to_string())
            } else {
                (trimmed, "latest".to_string())
            }
        };

        if name_part.is_empty() || reference.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("incomplete OCI image reference '{raw}'"),
            ));
        }

        let (registry, repository) = match name_part.split_once('/') {
            Some((first, rest))
                if first.contains('.') || first.contains(':') || first == "localhost" =>
            {
                let reg = if first == "docker.io" || first == "index.docker.io" {
                    "registry-1.docker.io"
                } else {
                    first
                };
                let repo = if reg == "registry-1.docker.io" && !rest.contains('/') {
                    format!("library/{rest}")
                } else {
                    rest.to_string()
                };
                (reg.to_string(), repo)
            }
            Some(_) => ("registry-1.docker.io".to_string(), name_part.to_string()),
            None => (
                "registry-1.docker.io".to_string(),
                format!("library/{name_part}"),
            ),
        };

        Ok(Self {
            registry,
            repository,
            reference,
        })
    }
}

/// Normalizes an image reference or rootfs name into a safe directory slug under `.hippo-state/rootfs/`.
pub fn sanitize_rootfs_slug(raw: &str) -> String {
    let slug: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = slug.trim_matches('-');
    if trimmed.is_empty() {
        "rootfs".to_string()
    } else {
        trimmed.to_string()
    }
}

pub fn rootfs_store_dir(workspace_root: &Path) -> io::Result<PathBuf> {
    let root = fs::canonicalize(workspace_root)?;
    Ok(root.join(".hippo-state").join("rootfs"))
}

/// Extracts a local `.tar` / `.tar.gz` / `.tgz` Linux rootfs archive into `.hippo-state/rootfs/<slug>`.
pub fn stage_rootfs_from_tarball(
    tarball_path: &Path,
    workspace_root: &Path,
    name: &str,
) -> io::Result<StagedRootfs> {
    if !tarball_path.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("tarball not found: {}", tarball_path.display()),
        ));
    }
    let slug = sanitize_rootfs_slug(name);
    let dest = rootfs_store_dir(workspace_root)?.join(&slug);
    if dest.exists() {
        fs::remove_dir_all(&dest)?;
    }
    fs::create_dir_all(&dest)?;

    extract_tar_archive(tarball_path, &dest)?;

    let staged = StagedRootfs {
        name: slug,
        path: dest.clone(),
        source: format!("tarball:{}", tarball_path.display()),
        arch: host_oci_arch().to_string(),
        layers_extracted: 1,
        created_unix_secs: now_unix_secs(),
    };
    write_staged_meta(&dest, &staged)?;
    Ok(staged)
}

/// Pulls an OCI Linux container image directly via the OCI Registry HTTP API v2 (no Docker required)
/// and unpacks its filesystem layers into `.hippo-state/rootfs/<slug>`.
pub fn pull_oci_image_to_rootfs(
    image_ref: &str,
    workspace_root: &Path,
    name_override: Option<&str>,
) -> io::Result<StagedRootfs> {
    let parsed = OciImageRef::parse(image_ref)?;
    let slug = sanitize_rootfs_slug(name_override.unwrap_or(image_ref));
    let dest = rootfs_store_dir(workspace_root)?.join(&slug);
    if dest.exists() {
        fs::remove_dir_all(&dest)?;
    }
    fs::create_dir_all(&dest)?;

    let accept_index = concat!(
        "application/vnd.oci.image.index.v1+json, ",
        "application/vnd.docker.distribution.manifest.list.v2+json, ",
        "application/vnd.oci.image.manifest.v1+json, ",
        "application/vnd.docker.distribution.manifest.v2+json"
    );
    let manifest_url = format!(
        "https://{}/v2/{}/manifests/{}",
        parsed.registry, parsed.repository, parsed.reference
    );

    let (token, top_manifest_bytes) = oci_get_with_auth(&manifest_url, Some(accept_index), None)?;
    let top_json: Value = serde_json::from_slice(&top_manifest_bytes).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid manifest JSON: {e}"),
        )
    })?;

    let target_arch = host_oci_arch();
    let manifest_json = if let Some(manifests) = top_json.get("manifests").and_then(Value::as_array)
    {
        let chosen = manifests
            .iter()
            .find(|m| {
                m.get("platform")
                    .and_then(|p| p.get("os"))
                    .and_then(Value::as_str)
                    == Some("linux")
                    && m.get("platform")
                        .and_then(|p| p.get("architecture"))
                        .and_then(Value::as_str)
                        == Some(target_arch)
            })
            .or_else(|| {
                manifests.iter().find(|m| {
                    m.get("platform")
                        .and_then(|p| p.get("os"))
                        .and_then(Value::as_str)
                        == Some("linux")
                })
            })
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("no linux/{target_arch} manifest found for '{image_ref}'"),
                )
            })?;
        let digest = chosen
            .get("digest")
            .and_then(Value::as_str)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "manifest missing digest"))?;
        let plat_url = format!(
            "https://{}/v2/{}/manifests/{}",
            parsed.registry, parsed.repository, digest
        );
        let (_, plat_bytes) = oci_get_with_auth(&plat_url, Some(accept_index), token.as_deref())?;
        serde_json::from_slice(&plat_bytes).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid platform manifest JSON: {e}"),
            )
        })?
    } else {
        top_json
    };

    let layers = manifest_json
        .get("layers")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("OCI manifest for '{image_ref}' contains no layers"),
            )
        })?;

    let tmp_dir = std::env::temp_dir().join(format!(
        "hippo-oci-{}-{}",
        std::process::id(),
        now_unix_secs()
    ));
    fs::create_dir_all(&tmp_dir)?;

    let mut extracted = 0usize;
    let extract_res: io::Result<()> = (|| {
        for (idx, layer) in layers.iter().enumerate() {
            let Some(digest) = layer.get("digest").and_then(Value::as_str) else {
                continue;
            };
            let blob_url = format!(
                "https://{}/v2/{}/blobs/{}",
                parsed.registry, parsed.repository, digest
            );
            let layer_file = tmp_dir.join(format!("layer-{idx}.tar"));
            oci_download_blob(&blob_url, token.as_deref(), &layer_file)?;
            extract_tar_archive(&layer_file, &dest)?;
            let _ = fs::remove_file(&layer_file);
            extracted += 1;
        }
        Ok(())
    })();
    let _ = fs::remove_dir_all(&tmp_dir);
    extract_res?;

    let staged = StagedRootfs {
        name: slug,
        path: dest.clone(),
        source: format!("oci:{image_ref}"),
        arch: target_arch.to_string(),
        layers_extracted: extracted,
        created_unix_secs: now_unix_secs(),
    };
    write_staged_meta(&dest, &staged)?;
    Ok(staged)
}

/// Copies a Linux `hippo-guestd` binary into a staged rootfs (default `usr/local/bin/hippo-guestd`).
pub fn inject_guestd_binary(
    rootfs_dir: &Path,
    guestd_bin: &Path,
    target_rel: &str,
) -> io::Result<PathBuf> {
    if !guestd_bin.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("guestd binary not found: {}", guestd_bin.display()),
        ));
    }
    let rel = target_rel.trim_start_matches('/');
    let dest = rootfs_dir.join(rel);
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::copy(guestd_bin, &dest)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dest, fs::Permissions::from_mode(0o755))?;
    }
    Ok(dest)
}

pub fn list_staged_rootfs(workspace_root: &Path) -> io::Result<Vec<StagedRootfs>> {
    let dir = rootfs_store_dir(workspace_root)?;
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        let p = entry.path();
        if !p.is_dir() {
            continue;
        }
        let meta_path = p.join(ROOTFS_META_FILE);
        if meta_path.is_file() {
            if let Ok(raw) = fs::read_to_string(&meta_path) {
                if let Ok(mut staged) = serde_json::from_str::<StagedRootfs>(&raw) {
                    staged.path = p;
                    out.push(staged);
                    continue;
                }
            }
        }
        out.push(StagedRootfs {
            name: entry.file_name().to_string_lossy().to_string(),
            path: p,
            source: "manual".to_string(),
            arch: host_oci_arch().to_string(),
            layers_extracted: 0,
            created_unix_secs: 0,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

pub fn remove_staged_rootfs(workspace_root: &Path, name: &str) -> io::Result<()> {
    let slug = sanitize_rootfs_slug(name);
    let target = rootfs_store_dir(workspace_root)?.join(&slug);
    if !target.exists() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("staged rootfs '{slug}' not found"),
        ));
    }
    fs::remove_dir_all(target)
}

/// Parses an RFC 6750 `WWW-Authenticate: Bearer realm="...",service="...",scope="..."` challenge.
pub fn parse_www_authenticate_bearer(
    header_value: &str,
) -> Option<(String, Option<String>, Option<String>)> {
    let trimmed = header_value.trim();
    let rest = trimmed
        .strip_prefix("Bearer ")
        .or_else(|| trimmed.strip_prefix("bearer "))?;

    let mut realm = None;
    let mut service = None;
    let mut scope = None;
    for part in rest.split(',') {
        let Some((k, v)) = part.trim().split_once('=') else {
            continue;
        };
        let val = v.trim().trim_matches('"').to_string();
        match k.trim().to_ascii_lowercase().as_str() {
            "realm" => realm = Some(val),
            "service" => service = Some(val),
            "scope" => scope = Some(val),
            _ => {}
        }
    }
    Some((realm?, service, scope))
}

fn host_oci_arch() -> &'static str {
    match std::env::consts::ARCH {
        "aarch64" => "arm64",
        "x86_64" => "amd64",
        other => other,
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn write_staged_meta(dest: &Path, staged: &StagedRootfs) -> io::Result<()> {
    let bytes = serde_json::to_vec_pretty(staged).map_err(io::Error::other)?;
    fs::write(dest.join(ROOTFS_META_FILE), bytes)
}

fn extract_tar_archive(archive: &Path, dest: &Path) -> io::Result<()> {
    let mut cmd = Command::new("tar");
    #[cfg(unix)]
    cmd.arg("--no-same-owner");
    let out = cmd.arg("-xf").arg(archive).arg("-C").arg(dest).output()?;
    if out.status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "tar extraction failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )))
    }
}

fn curl_bin() -> &'static str {
    if cfg!(target_os = "windows") {
        "curl.exe"
    } else {
        "curl"
    }
}

fn oci_get_with_auth(
    url: &str,
    accept: Option<&str>,
    existing_token: Option<&str>,
) -> io::Result<(Option<String>, Vec<u8>)> {
    let (status, headers, body) = curl_get_with_headers(url, accept, existing_token)?;
    if status == 200 {
        return Ok((existing_token.map(String::from), body));
    }
    if status == 401 {
        let auth_hdr = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("www-authenticate"))
            .map(|(_, v)| v.as_str())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "OCI registry returned 401 without WWW-Authenticate header",
                )
            })?;
        let (realm, service, scope) = parse_www_authenticate_bearer(auth_hdr).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("unsupported OCI WWW-Authenticate header: {auth_hdr}"),
            )
        })?;
        let mut token_url = realm;
        let mut sep = if token_url.contains('?') { '&' } else { '?' };
        if let Some(svc) = service {
            token_url.push(sep);
            token_url.push_str(&format!("service={svc}"));
            sep = '&';
        }
        if let Some(sc) = scope {
            token_url.push(sep);
            token_url.push_str(&format!("scope={sc}"));
        }
        let (tok_status, _, tok_body) = curl_get_with_headers(&token_url, None, None)?;
        if tok_status != 200 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("OCI token exchange failed with HTTP {tok_status}"),
            ));
        }
        let tok_json: Value = serde_json::from_slice(&tok_body)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let token = tok_json
            .get("token")
            .or_else(|| tok_json.get("access_token"))
            .and_then(Value::as_str)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "OCI auth response missing token field",
                )
            })?
            .to_string();

        let (retry_status, _, retry_body) = curl_get_with_headers(url, accept, Some(&token))?;
        if retry_status != 200 {
            return Err(io::Error::other(format!(
                "OCI request failed after token exchange with HTTP {retry_status}"
            )));
        }
        return Ok((Some(token), retry_body));
    }
    Err(io::Error::other(format!(
        "OCI registry returned HTTP {status} for {url}"
    )))
}

type HttpResponseParts = (u16, Vec<(String, String)>, Vec<u8>);

fn curl_get_with_headers(
    url: &str,
    accept: Option<&str>,
    bearer_token: Option<&str>,
) -> io::Result<HttpResponseParts> {
    let mut cmd = Command::new(curl_bin());
    cmd.args(["-sS", "-L", "-i", "--max-time", "60"]);
    if let Some(acc) = accept {
        cmd.arg("-H").arg(format!("Accept: {acc}"));
    }
    if let Some(tok) = bearer_token {
        cmd.arg("-H").arg(format!("Authorization: Bearer {tok}"));
    }
    cmd.arg(url);
    let out = cmd.output()?;
    if !out.status.success() {
        return Err(io::Error::other(
            String::from_utf8_lossy(&out.stderr).trim().to_string(),
        ));
    }
    Ok(parse_curl_included_response(&out.stdout))
}

fn oci_download_blob(url: &str, bearer_token: Option<&str>, dest: &Path) -> io::Result<()> {
    let mut cmd = Command::new(curl_bin());
    cmd.args(["-sS", "-f", "-L", "--max-time", "180"]);
    if let Some(tok) = bearer_token {
        cmd.arg("-H").arg(format!("Authorization: Bearer {tok}"));
    }
    cmd.arg("-o").arg(dest).arg(url);
    let out = cmd.output()?;
    if out.status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "failed to download OCI blob: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )))
    }
}

fn parse_curl_included_response(raw: &[u8]) -> HttpResponseParts {
    let mut cursor = raw;
    let mut status = 200u16;
    let mut headers = Vec::new();
    loop {
        let split = cursor
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .map(|p| (p, 4))
            .or_else(|| cursor.windows(2).position(|w| w == b"\n\n").map(|p| (p, 2)));
        let Some((hdr_end, sep)) = split else {
            return (status, headers, cursor.to_vec());
        };
        let hdr_text = String::from_utf8_lossy(&cursor[..hdr_end]);
        let mut lines = hdr_text.lines();
        let first = lines.next().unwrap_or("");
        if !first.starts_with("HTTP/") {
            return (status, headers, cursor.to_vec());
        }
        status = first
            .split_whitespace()
            .nth(1)
            .and_then(|c| c.parse::<u16>().ok())
            .unwrap_or(200);
        headers.clear();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.push((k.trim().to_string(), v.trim().to_string()));
            }
        }
        cursor = &cursor[hdr_end + sep..];
        if !(100..400).contains(&status) || !cursor.starts_with(b"HTTP/") {
            break;
        }
    }
    (status, headers, cursor.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_oci_image_references_and_bearer_challenges() {
        let a = OciImageRef::parse("alpine:3.21").unwrap();
        assert_eq!(a.registry, "registry-1.docker.io");
        assert_eq!(a.repository, "library/alpine");
        assert_eq!(a.reference, "3.21");

        let b = OciImageRef::parse("ghcr.io/megacoderkim/hippo-linux-dev:latest").unwrap();
        assert_eq!(b.registry, "ghcr.io");
        assert_eq!(b.repository, "megacoderkim/hippo-linux-dev");
        assert_eq!(b.reference, "latest");

        let c = OciImageRef::parse("debian").unwrap();
        assert_eq!(c.repository, "library/debian");
        assert_eq!(c.reference, "latest");

        assert!(OciImageRef::parse("bad;ref").is_err());

        let (realm, svc, scope) = parse_www_authenticate_bearer(
            r#"Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:library/alpine:pull""#,
        )
        .unwrap();
        assert_eq!(realm, "https://auth.docker.io/token");
        assert_eq!(svc.as_deref(), Some("registry.docker.io"));
        assert_eq!(scope.as_deref(), Some("repository:library/alpine:pull"));
    }

    #[test]
    fn stages_lists_injects_guestd_and_removes_local_tarball_rootfs() {
        let tmp = std::env::temp_dir().join(format!("hippo-rootfs-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let src_dir = tmp.join("src-rootfs");
        let ws = tmp.join("ws");
        fs::create_dir_all(src_dir.join("etc")).unwrap();
        fs::create_dir_all(&ws).unwrap();
        fs::write(src_dir.join("etc/os-release"), "NAME=HippoLinux\n").unwrap();

        let tarball = tmp.join("sample.tar");
        let tar_status = Command::new("tar")
            .arg("-cf")
            .arg(&tarball)
            .arg("-C")
            .arg(&src_dir)
            .arg("etc")
            .status()
            .unwrap();
        assert!(tar_status.success());

        let staged = stage_rootfs_from_tarball(&tarball, &ws, "sample-linux").unwrap();
        assert!(staged.path.join("etc/os-release").is_file());

        let fake_guestd = tmp.join("hippo-guestd-bin");
        fs::write(&fake_guestd, b"#!/bin/sh\necho guestd\n").unwrap();
        let injected =
            inject_guestd_binary(&staged.path, &fake_guestd, "/usr/local/bin/hippo-guestd")
                .unwrap();
        assert!(injected.is_file());

        let listed = list_staged_rootfs(&ws).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].name, "sample-linux");

        remove_staged_rootfs(&ws, "sample-linux").unwrap();
        assert!(list_staged_rootfs(&ws).unwrap().is_empty());

        let _ = fs::remove_dir_all(&tmp);
    }
}
