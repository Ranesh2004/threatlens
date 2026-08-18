from backend.app.analyzers.input_detector import InputDetector

def test_ip_detection():
    v4 = InputDetector.detect("8.8.8.8")
    assert v4["detected_type"] == "IPv4"
    
    v6 = InputDetector.detect("2001:4860:4860::8888")
    assert v6["detected_type"] == "IPv6"

def test_hash_detection():
    md5 = InputDetector.detect("d41d8cd98f00b204e9800998ecf8427e")
    assert md5["detected_type"] == "MD5"
    
    sha256 = InputDetector.detect("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    assert sha256["detected_type"] == "SHA-256"

def test_email_detection():
    email = InputDetector.detect("analyst@threatlens.io")
    assert email["detected_type"] == "Email"

def test_url_detection():
    url = InputDetector.detect("https://secure-login.example.com/auth?token=123")
    assert url["detected_type"] == "URL"

def test_domain_detection():
    domain = InputDetector.detect("google.com")
    assert domain["detected_type"] == "Domain"
