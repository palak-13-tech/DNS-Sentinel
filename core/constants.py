"""Shared DNS and domain-analysis constants."""

MULTI_LABEL_PUBLIC_SUFFIXES = {
    "ac.uk", "co.in", "co.jp", "co.nz", "co.uk", "com.au", "com.br",
    "com.cn", "com.in", "com.mx", "com.sg", "edu.au", "gov.in", "org.au",
    "org.uk",
}
DNS_TYPE_MAP = {
    1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX",
    16: "TXT", 28: "AAAA", 33: "SRV", 35: "NAPTR", 64: "SVCB", 65: "HTTPS",
}
RCODE_MAP = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 5: "REFUSED"}
POPULAR_BRANDS = (
    "google", "paypal", "microsoft", "apple", "amazon", "facebook",
    "instagram", "netflix", "sbi", "hdfc", "icici", "paytm", "github",
    "linkedin", "whatsapp", "youtube", "chase", "wellsfargo", "citibank",
    "bankofamerica", "airtel", "flipkart", "phonepe", "dropbox", "adobe",
    "yahoo", "icloud", "outlook",
)
