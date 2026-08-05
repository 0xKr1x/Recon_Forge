"""URL normalization, noise reduction, and pattern deduplication utilities."""

import re
from urllib.parse import urlparse, parse_qs, urlunparse, urlencode
from typing import List, Set, Dict, Tuple, Optional


class URLFilter:
    """Utility class for URL filtering, normalization, and noise reduction."""

    # Static file extensions to filter out from high-value analysis
    STATIC_EXTENSIONS = {
        '.jpg', '.jpeg', '.png', '.gif', '.svg', '.ico', '.webp', '.bmp', '.tiff',
        '.css', '.scss', '.less',
        '.ttf', '.woff', '.woff2', '.eot', '.otf',
        '.mp4', '.mp3', '.avi', '.mov', '.wmv', '.flv', '.webm', '.m4a', '.wav',
        '.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx',
        '.zip', '.tar', '.gz', '.tgz', '.rar', '.7z'
    }

    # Common third-party noise domains / scripts
    THIRD_PARTY_NOISE = {
        'google-analytics.com', 'googletagmanager.com', 'facebook.net',
        'facebook.com', 'twitter.com', 'linkedin.com', 'hotjar.com',
        'doubleclick.net', 'intercom.io', 'crisp.chat', 'zendesk.com',
        'sentry.io', 'cloudflare.com', 'cdn.jsdelivr.net', 'cdnjs.cloudflare.com'
    }

    # Noise paths / false positive patterns
    NOISE_PATHS = [
        r'/wp-content/uploads/',
        r'/assets/images/',
        r'/assets/fonts/',
        r'/assets/css/',
        r'/static/img/',
        r'/static/css/',
        r'/static/fonts/',
        r'/node_modules/',
        r'cdn-cgi/email-decode',
        r'data:image/',
        r'blob:'
    ]

    @staticmethod
    def normalize_url(url: str) -> str:
        """
        Normalize a URL for reliable comparison and deduplication.
        - Lowercases scheme and netloc.
        - Removes default ports (:80, :443).
        - Sorts query parameters.
        - Strips trailing slash from path (unless path is empty or '/').
        - Strips URL fragments (#...).
        """
        if not url or not isinstance(url, str):
            return ""

        url = url.strip()
        if not url:
            return ""

        # Handle scheme-less URLs (e.g. example.com/path) or uppercase schemes
        if not url.lower().startswith(('http://', 'https://')):
            url = 'http://' + url


        try:
            parsed = urlparse(url)
            scheme = parsed.scheme.lower()
            netloc = parsed.netloc.lower()

            # Remove default ports
            if scheme == 'http' and netloc.endswith(':80'):
                netloc = netloc[:-3]
            elif scheme == 'https' and netloc.endswith(':443'):
                netloc = netloc[:-4]

            # Normalize path
            path = parsed.path
            if not path:
                path = '/'
            elif len(path) > 1 and path.endswith('/'):
                path = path[:-1]

            # Sort query parameters for consistent hashing
            query = ""
            if parsed.query:
                params = parse_qs(parsed.query, keep_blank_values=True)
                sorted_params = []
                for k in sorted(params.keys()):
                    for v in sorted(params[k]):
                        sorted_params.append((k, v))
                query = urlencode(sorted_params)

            # Reconstruct URL without fragment
            normalized = urlunparse((scheme, netloc, path, parsed.params, query, ''))
            return normalized

        except Exception:
            return url

    @classmethod
    def is_static_asset(cls, url: str) -> bool:
        """Check if URL points to a static media/style asset."""
        try:
            parsed = urlparse(url.lower())
            path = parsed.path
            for ext in cls.STATIC_EXTENSIONS:
                if path.endswith(ext):
                    return True
        except Exception:
            pass
        return False

    @classmethod
    def is_third_party_noise(cls, url: str) -> bool:
        """Check if URL is from a third-party analytics/ad domain or noise path."""
        try:
            parsed = urlparse(url.lower())
            domain = parsed.netloc.split(':')[0]

            for noise_domain in cls.THIRD_PARTY_NOISE:
                if domain == noise_domain or domain.endswith('.' + noise_domain):
                    return True

            url_lower = url.lower()
            for pattern in cls.NOISE_PATHS:
                if re.search(pattern, url_lower):
                    return True

        except Exception:
            pass
        return False

    @staticmethod
    def get_pattern_signature(url: str) -> str:
        """
        Extract a structural pattern signature for a URL based on netloc, path structure, and param keys.
        Example: http://target.com/item.php?id=123 & http://target.com/item.php?id=456
        Both have signature: target.com/item.php?id
        """
        try:
            parsed = urlparse(url)
            netloc = parsed.netloc.lower()
            path = parsed.path

            # Replace numeric path segments with {id} for structural clustering
            path_parts = path.split('/')
            normalized_parts = []
            for part in path_parts:
                if part.isdigit() or re.match(r'^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$', part):
                    normalized_parts.append('{id}')
                else:
                    normalized_parts.append(part)
            norm_path = '/'.join(normalized_parts)

            # Extract parameter keys
            param_keys = []
            if parsed.query:
                params = parse_qs(parsed.query, keep_blank_values=True)
                param_keys = sorted(params.keys())

            sig = f"{netloc}{norm_path}?{'&'.join(param_keys)}"
            return sig

        except Exception:
            return url

    @classmethod
    def cluster_and_deduplicate_urls(cls, urls: List[str], max_samples_per_pattern: int = 5) -> List[str]:
        """
        Cluster URLs by their structural pattern signature and keep at most `max_samples_per_pattern` URLs per pattern.
        This dramatically reduces URL bloat (e.g. 10,000 product URLs down to 5 representative samples).
        """
        pattern_counts: Dict[str, int] = {}
        filtered_urls: List[str] = []
        seen_normalized: Set[str] = set()

        for url in urls:
            norm_url = cls.normalize_url(url)
            if not norm_url or norm_url in seen_normalized:
                continue

            seen_normalized.add(norm_url)

            sig = cls.get_pattern_signature(norm_url)
            count = pattern_counts.get(sig, 0)

            if count < max_samples_per_pattern:
                pattern_counts[sig] = count + 1
                filtered_urls.append(norm_url)

        return filtered_urls
