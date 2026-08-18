import re
import ipaddress
from typing import Dict, Any

class InputDetector:
    MD5_REGEX = re.compile(r'^[a-fA-F0-9]{32}$')
    SHA1_REGEX = re.compile(r'^[a-fA-F0-9]{40}$')
    SHA256_REGEX = re.compile(r'^[a-fA-F0-9]{64}$')
    EMAIL_REGEX = re.compile(r'^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$')
    URL_REGEX = re.compile(r'^(https?:\/\/)?([\w\.-]+)\.([a-zA-Z]{2,})(\/.*)?$', re.IGNORECASE)
    DOMAIN_REGEX = re.compile(r'^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$')

    @classmethod
    def detect(cls, value: str) -> Dict[str, Any]:
        val = value.strip()
        if not val:
            return {
                "detected_type": "Unknown",
                "input_value": val,
                "confidence": 0.0,
                "formatted_type": "Unknown Input"
            }

        # Check IP addresses
        try:
            ip_obj = ipaddress.ip_address(val)
            if isinstance(ip_obj, ipaddress.IPv4Address):
                return {
                    "detected_type": "IPv4",
                    "input_value": val,
                    "confidence": 1.0,
                    "formatted_type": "IPv4 Address"
                }
            elif isinstance(ip_obj, ipaddress.IPv6Address):
                return {
                    "detected_type": "IPv6",
                    "input_value": val,
                    "confidence": 1.0,
                    "formatted_type": "IPv6 Address"
                }
        except ValueError:
            pass

        # Check Hashes
        if cls.SHA256_REGEX.match(val):
            return {
                "detected_type": "SHA-256",
                "input_value": val,
                "confidence": 1.0,
                "formatted_type": "SHA-256 Hash"
            }
        if cls.SHA1_REGEX.match(val):
            return {
                "detected_type": "SHA-1",
                "input_value": val,
                "confidence": 1.0,
                "formatted_type": "SHA-1 Hash"
            }
        if cls.MD5_REGEX.match(val):
            return {
                "detected_type": "MD5",
                "input_value": val,
                "confidence": 1.0,
                "formatted_type": "MD5 Hash"
            }

        # Check Email
        if cls.EMAIL_REGEX.match(val):
            return {
                "detected_type": "Email",
                "input_value": val,
                "confidence": 0.95,
                "formatted_type": "Email Address"
            }

        # Check Explicit URL (has http/https or path/query parameters)
        if val.lower().startswith(("http://", "https://", "ftp://")) or "/" in val or "?" in val or "#" in val:
            return {
                "detected_type": "URL",
                "input_value": val,
                "confidence": 0.9,
                "formatted_type": "Web URL"
            }

        # Check Domain
        if cls.DOMAIN_REGEX.match(val):
            return {
                "detected_type": "Domain",
                "input_value": val,
                "confidence": 0.85,
                "formatted_type": "Domain Name"
            }

        # General URL fallback if matches pattern
        if cls.URL_REGEX.match(val):
            return {
                "detected_type": "URL",
                "input_value": val,
                "confidence": 0.75,
                "formatted_type": "Web URL"
            }

        return {
            "detected_type": "Unknown",
            "input_value": val,
            "confidence": 0.1,
            "formatted_type": "Unrecognized Format"
        }
