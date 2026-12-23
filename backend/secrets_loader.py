"""AWS Secrets Manager overlay for LDE settings.

Activated when the environment variable ``LDE_SECRETS_SOURCE=aws`` is set.
When active, each secret listed in ``_SECRET_MAP`` is fetched from Secrets
Manager by name and merged on top of the file-based settings dict.

When ``LDE_SECRETS_SOURCE`` is absent or set to any other value the overlay
is a complete no-op — local `.settings.json` continues to be used as before.

Secrets Manager access uses the ECS task role credentials provided by the
EC2 instance metadata endpoint (no explicit AWS credentials needed in code).
The AWS region is read from the ``AWS_DEFAULT_REGION`` or ``AWS_REGION``
environment variable (ECS sets these automatically on Fargate).

Secret format
-------------
All secrets are plain strings except these JSON objects: ``lde/basic-auth``
(``{"<username>": "<sha256_of_password>", ...}``), ``lde/github`` (the GitHub
org map) and the old ``lde/github-pat`` (``{"<org>": "<token>"}``).

    lde/github           → settings key ``github_secret``: the whole GitHub org map
                            (backend/gh_config.py), PATs and inline app keys included
    lde/github-pat       → (old, read only to migrate) settings key ``github_pats`` (JSON object ``{"<org>": "<token>"}``)
    lde/dtrack-api-key    → settings key ``dtrack_api_key``
    lde/gemini-api-key    → settings key ``gemini_api_key``
    lde/basic-auth        → settings key ``basic_auth_credentials`` (JSON object)
"""

import json
import os
import re
import threading
import time
import urllib.error
import urllib.request
import uuid

from . import log as log_mod

logger = log_mod.get('secrets_loader')

_ENABLED = os.environ.get('LDE_SECRETS_SOURCE', '').lower() == 'aws'

# Mapping of Secrets Manager secret name → settings key
_SECRET_MAP = {
    'lde/github': '_github',          # the org map -> github_secret
    'lde/github-pat': 'github_pats',
    'lde/dtrack-api-key': 'dtrack_api_key',
    'lde/gemini-api-key': 'gemini_api_key',
    'lde/basic-auth': 'basic_auth_credentials',
}

_TIMEOUT = 5
# Terraform creates each secret shell with this value; it means "not set yet".
_PLACEHOLDER = 'REPLACE_ME'
_region = os.environ.get('AWS_DEFAULT_REGION') or os.environ.get('AWS_REGION', 'us-east-1')

# load_settings() runs on every request, ALB health checks included, so an
# uncached overlay made ~25k GetSecretValue calls a day. Each successful fetch
# (or absent secret) is reused for _CACHE_TTL seconds: a rotated secret takes effect
# within that time. Failed fetches are not cached.
_CACHE_TTL = 60
_cache = {}  # secret name -> (time.monotonic() at fetch, value, or None if absent)
# One lock per secret, not one global lock: a single slow or hung fetch (AWS
# Secrets Manager outage, up to _TIMEOUT=5s x 4 secrets) must not serialize
# every other inbound request behind it, including ALB health checks.
# Pre-created from the static _SECRET_MAP keys, so no lock-creation race.
_cache_locks = {name: threading.Lock() for name in _SECRET_MAP}


def _imds_token():
    """Retrieve an IMDSv2 session token from the EC2 instance metadata service."""
    req = urllib.request.Request(
        'http://169.254.169.254/latest/api/token',
        headers={'X-aws-ec2-metadata-token-ttl-seconds': '21600'},
        method='PUT',
    )
    with urllib.request.urlopen(req, timeout=_TIMEOUT) as resp:
        return resp.read().decode()


def _get_aws_credentials():
    """Retrieve temporary credentials from the ECS task credential endpoint.

    ECS Fargate sets the ``AWS_CONTAINER_CREDENTIALS_RELATIVE_URI`` environment
    variable; we read credentials from there.  Falls back to the EC2 IMDS role
    endpoint for local EC2 testing.
    """
    rel_uri = os.environ.get('AWS_CONTAINER_CREDENTIALS_RELATIVE_URI')
    if rel_uri:
        url = f'http://169.254.170.2{rel_uri}'
        req = urllib.request.Request(url)
        with urllib.request.urlopen(req, timeout=_TIMEOUT) as resp:
            return json.loads(resp.read())

    # Fallback: EC2 IMDS (useful when running on EC2, not Fargate)
    imds_token = _imds_token()
    role_url = 'http://169.254.169.254/latest/meta-data/iam/security-credentials/'
    req = urllib.request.Request(
        role_url, headers={'X-aws-ec2-metadata-token': imds_token}
    )
    with urllib.request.urlopen(req, timeout=_TIMEOUT) as resp:
        role_name = resp.read().decode().strip().splitlines()[0]

    creds_url = f'{role_url}{role_name}'
    req = urllib.request.Request(
        creds_url, headers={'X-aws-ec2-metadata-token': imds_token}
    )
    with urllib.request.urlopen(req, timeout=_TIMEOUT) as resp:
        return json.loads(resp.read())


_ERROR_TYPE_RE = re.compile(r'[A-Za-z]{1,64}')


def _error_type(exc):
    """Return the AWS error name in *exc* (``'AccessDeniedException'``), or ``''``.

    Secrets Manager answers most failures with HTTP 400, so the status alone
    says little. Only a plain name is returned, never the rest of the body.
    The body can be read once, so the name is kept on *exc*.
    """
    name = getattr(exc, 'aws_error_type', None)
    if name is None:
        try:
            name = json.loads(exc.read(4096))['__type'].rsplit('#', 1)[-1]
        except Exception:  # an unreadable body must not hide the original error
            name = ''
        if not _ERROR_TYPE_RE.fullmatch(name):
            name = ''
        exc.aws_error_type = name
    return name


def _describe(exc):
    """``'HTTP 400 AccessDeniedException'``: safe to log and to show."""
    return f'HTTP {exc.code} {_error_type(exc)}'.rstrip()


def _is_absent(exc):
    """True when AWS says the secret does not exist (HTTP 400, not 404)."""
    return exc.code == 404 or _error_type(exc) == 'ResourceNotFoundException'


def _sign_and_fetch(secret_name):
    """Fetch a single secret value from AWS Secrets Manager (``GetSecretValue``)."""
    result = _sm_request('GetSecretValue', {'SecretId': secret_name})
    # GetSecretValue returns SecretString for text secrets
    return result.get('SecretString', '')


def get_secret_fresh(secret_name):
    """Return *secret_name*'s current value straight from AWS (no cache), or None if absent.

    For read-modify-write of a secret. Raises RuntimeError on failure.
    """
    if secret_name not in _SECRET_MAP:
        raise ValueError(f'Not an LDE secret: {secret_name}')
    try:
        return _sign_and_fetch(secret_name)
    except urllib.error.HTTPError as exc:
        absent, reason = _is_absent(exc), _describe(exc)
        exc.close()
        if absent:
            return None
        raise RuntimeError(f'AWS Secrets Manager refused to read {secret_name} '
                           f'({reason}).') from None
    except RuntimeError:
        raise
    except Exception as exc:
        raise RuntimeError(f'Could not read {secret_name} from AWS Secrets Manager: '
                           f'{type(exc).__name__}') from None


def put_secret(secret_name, value):
    """Write *value* as the new current version of *secret_name* (``PutSecretValue``).

    Only secrets in _SECRET_MAP can be written, and the cached copy is dropped
    so the next load_settings() reads the new value. The value is never logged.
    Raises RuntimeError on any failure, with no AWS response body in the message.
    """
    if secret_name not in _SECRET_MAP:
        raise ValueError(f'Not an LDE secret: {secret_name}')
    try:
        # The AWS SDKs add ClientRequestToken; a raw request must send its own.
        _sm_request('PutSecretValue', {'SecretId': secret_name, 'SecretString': value,
                                       'ClientRequestToken': str(uuid.uuid4())})
    except urllib.error.HTTPError as exc:
        reason = _describe(exc)
        hint = (' The task role needs secretsmanager:PutSecretValue on it.'
                if _error_type(exc) == 'AccessDeniedException' else '')
        exc.close()
        logger.warning('write to secret %s failed: %s', secret_name, reason)
        raise RuntimeError(f'AWS Secrets Manager refused the write to {secret_name} '
                           f'({reason}).{hint}') from None
    except RuntimeError:
        raise
    except Exception as exc:
        raise RuntimeError(f'Could not write {secret_name} to AWS Secrets Manager: '
                           f'{type(exc).__name__}') from None
    with _cache_locks[secret_name]:
        _cache.pop(secret_name, None)


def _sm_request(target, body):
    """Send one SigV4-signed Secrets Manager API call (*target*, JSON *body*); return the JSON reply.

    Implements a minimal SigV4 signed POST via the Secrets Manager HTTPS endpoint.
    """
    import base64
    import datetime
    import hashlib
    import hmac

    try:
        creds = _get_aws_credentials()
    except Exception as exc:
        raise RuntimeError(f'Cannot retrieve AWS credentials: {exc}') from exc

    access_key = creds.get('AccessKeyId') or creds.get('access_key_id', '')
    secret_key = creds.get('SecretAccessKey') or creds.get('secret_access_key', '')
    session_token = creds.get('Token') or creds.get('security_token', '')

    if not access_key or not secret_key:
        raise RuntimeError('AWS credentials missing AccessKeyId or SecretAccessKey')

    service = 'secretsmanager'
    host = f'{service}.{_region}.amazonaws.com'
    endpoint = f'https://{host}/'

    now = datetime.datetime.utcnow()
    amz_date = now.strftime('%Y%m%dT%H%M%SZ')
    date_stamp = now.strftime('%Y%m%d')

    payload = json.dumps(body)
    payload_bytes = payload.encode('utf-8')
    payload_hash = hashlib.sha256(payload_bytes).hexdigest()

    signed_headers_list = ['content-type', 'host', 'x-amz-date', 'x-amz-target']
    if session_token:
        signed_headers_list.append('x-amz-security-token')
    signed_headers_list.sort()
    signed_headers = ';'.join(signed_headers_list)

    headers_dict = {
        'Content-Type': 'application/x-amz-json-1.1',
        'Host': host,
        'X-Amz-Date': amz_date,
        'X-Amz-Target': f'secretsmanager.{target}',
    }
    if session_token:
        headers_dict['X-Amz-Security-Token'] = session_token

    canonical_headers = ''.join(
        f'{k.lower()}:{v}\n'
        for k, v in sorted(headers_dict.items(), key=lambda x: x[0].lower())
    )

    canonical_request = '\n'.join([
        'POST',
        '/',
        '',
        canonical_headers,
        signed_headers,
        payload_hash,
    ])

    credential_scope = f'{date_stamp}/{_region}/{service}/aws4_request'
    string_to_sign = '\n'.join([
        'AWS4-HMAC-SHA256',
        amz_date,
        credential_scope,
        hashlib.sha256(canonical_request.encode()).hexdigest(),
    ])

    def _hmac(key, msg):
        return hmac.new(key, msg.encode('utf-8'), hashlib.sha256).digest()

    signing_key = _hmac(
        _hmac(
            _hmac(
                _hmac(f'AWS4{secret_key}'.encode('utf-8'), date_stamp),
                _region,
            ),
            service,
        ),
        'aws4_request',
    )
    signature = hmac.new(signing_key, string_to_sign.encode('utf-8'), hashlib.sha256).hexdigest()

    auth_header = (
        f'AWS4-HMAC-SHA256 Credential={access_key}/{credential_scope}, '
        f'SignedHeaders={signed_headers}, Signature={signature}'
    )
    headers_dict['Authorization'] = auth_header
    headers_dict['Content-Length'] = str(len(payload_bytes))

    req = urllib.request.Request(endpoint, data=payload_bytes, headers=headers_dict, method='POST')
    with urllib.request.urlopen(req, timeout=_TIMEOUT) as resp:
        return json.loads(resp.read())


def _cached_fetch(secret_name):
    """Return the secret's value, or None when it does not exist.

    Raises on any other failure, which is not cached. Fetches of the same
    secret are single-flight (serialized through that secret's own lock,
    with a re-check after acquiring it in case another thread already
    refreshed the cache); fetches of a *different* secret are not blocked
    by it.
    """
    now = time.monotonic()
    hit = _cache.get(secret_name)
    if hit and now - hit[0] < _CACHE_TTL:
        return hit[1]
    with _cache_locks[secret_name]:
        now = time.monotonic()
        hit = _cache.get(secret_name)
        if hit and now - hit[0] < _CACHE_TTL:
            return hit[1]
        try:
            value = _sign_and_fetch(secret_name)
        except urllib.error.HTTPError as exc:
            if not _is_absent(exc):
                raise
            logger.debug('secret %s not found in Secrets Manager, skipping', secret_name)
            value = None
        _cache[secret_name] = (now, value)
        return value


def _parse_pats(raw):
    """Parse the lde/github-pat secret into {org: token}; {} when malformed.

    The value is never logged, only the fact that it was rejected.
    """
    if raw.strip() == _PLACEHOLDER:
        return {}  # PATs are optional now that the GitHub App is the primary credential
    try:
        doc = json.loads(raw)
    except ValueError:
        doc = None
    if not isinstance(doc, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in doc.items()):
        logger.warning('secret lde/github-pat must be a JSON object of {org: token} '
                       '(a plain-string token is the old format); ignoring it')
        return {}
    return doc


def _parse_github(raw):
    """Parse lde/github into ``github_secret`` (or ``github_secret_error``); {} when unset.

    Only the JSON shape is checked here; gh_config validates the map. The value
    is never logged.
    """
    if raw is None or not raw.strip() or raw.strip() == _PLACEHOLDER:
        return {}
    try:
        doc = json.loads(raw)
    except ValueError:
        doc = None
    if not isinstance(doc, dict):
        logger.warning('secret lde/github must be a JSON object {"orgs": {...}}; GitHub calls '
                       'fail until it is fixed')
        return {'github_secret_error': 'The lde/github secret is not a JSON object. Fix it '
                                       '(docs/github-app.md) or set it back to REPLACE_ME.'}
    return {'github_secret': doc}


def _mark_unreadable(settings_dict, settings_key, reason):
    """An unreadable lde/github fails closed: never fall back to the old GitHub secrets."""
    if settings_key == '_github':
        settings_dict['github_secret_error'] = (f'Could not read the lde/github secret ({reason}). '
                                                'GitHub calls fail until it can be read.')


def overlay(settings_dict):
    """Overlay AWS Secrets Manager values onto *settings_dict* in place.

    If ``LDE_SECRETS_SOURCE`` is not ``aws``, returns *settings_dict* unchanged.
    Individual secret fetch failures are logged and skipped so a single
    missing/inaccessible secret does not prevent the server from starting.
    """
    if not _ENABLED:
        return settings_dict

    for secret_name, settings_key in _SECRET_MAP.items():
        try:
            value = _cached_fetch(secret_name)
            if settings_key == '_github':
                settings_dict.update(_parse_github(value))
                continue
            if value and settings_key == 'github_pats':
                value = _parse_pats(value)
            if value:
                settings_dict[settings_key] = value
        except urllib.error.HTTPError as exc:
            reason = _describe(exc)
            logger.warning('failed to fetch secret %s: %s', secret_name, reason)
            _mark_unreadable(settings_dict, settings_key, reason)
        except Exception as exc:
            logger.warning('failed to fetch secret %s: %s', secret_name, exc)
            _mark_unreadable(settings_dict, settings_key, type(exc).__name__)

    return settings_dict
