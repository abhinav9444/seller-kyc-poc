Place the official UIDAI Offline e-KYC public certificate here as:

    uidai_offline_publickey.cer

Current cert (as of July 2026): https://uidai.gov.in/images/authDoc/uidai_offline_publickey_2026.cer
(issued Feb 2026, expires Feb 2029 - matches documents signed since then).
Full list of dated certs: https://uidai.gov.in/en/916-developer-section/data-and-downloads-section/19388-uidai-certificate-details-2.html

Download it, save it here under the exact filename above, and restart the
app. Without this file, aadhaar_parser.verify_signature() falls back to
verifying against the certificate embedded in the document itself (see
the docstring on that function for what that fallback does and doesn't
prove).
