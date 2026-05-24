import re
import json

INPUT_FILE  = "../input/raw-text.txt"
OUTPUT_FILE = "../output/output.json"

# -- Patterns --

# Matches a standard email address: letters/digits/symbols, then @, then a domain with a TLD
# Example: james.okafor@gmail.com
EMAIL       = r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}"

# Matches only ALU staff emails - must end with exactly @alueducation.com
# Example: amara.diallo@alueducation.com
ALU_STAFF   = r"[a-zA-Z0-9._%+\-]+@alueducation\.com"

# Matches only ALU alumni emails — must end with @alumni.alueducation.com
# Example: aisha.mensah@alumni.alueducation.com
ALU_ALUMNI  = r"[a-zA-Z0-9._%+\-]+@alumni\.alueducation\.com"

# Matches only ALU Social Innovation emails — must end with @si.alueducation.com
# Example: felix.osei@si.alueducation.com
ALU_SI      = r"[a-zA-Z0-9._%+\-]+@si\.alueducation\.com"

# Matches URLs starting with http or https, stops at whitespace or quote characters
# Example: https://portal.alueducation.com/onboarding/new
URL         = r"https?://[^\s<>\"']+"

# Matches 16-digit card numbers written in 4 groups of 4, separated by a space or dash
# Example: 4242 4242 4242 4242  or  4000-1234-5678-9010
CREDIT_CARD = r"\b\d{4}[\s\-]\d{4}[\s\-]\d{4}[\s\-]\d{4}\b"

# Matches a hashtag that starts with a letter — the (?<!\S) ensures # is not inside a word
# Example: #DevTools, #cohort2026  —  excludes ##double and #123numeric
HASHTAG     = r"(?<!\S)#([a-zA-Z][a-zA-Z0-9_]*)"

# Matches a currency symbol followed by an amount, with optional thousands separator and decimals
# Example: $1,000.00  £899.00  ₦12,500.00  ¥5000
CURRENCY    = r"[$£€¥₦]\s?\d{1,3}(,\d{3})*(\.\d{2})?"

# Patterns used to detect hostile input before extraction runs
THREAT_PATTERNS = [
    r"(?i)(select\s+\*|drop\s+table|insert\s+into|delete\s+from|union\s+select)", # SQL injection attempts
    r"(?i)(<script[\s>]|</script>|onerror\s*=|javascript:)",                      # XSS attack vectors
    r"\.\./",                                                                     # Directory traversal   
    r"(\$\{|\{\{)",                                                               # Server-side template injection
    r"(?i)jndi:",                                                                 # Log4Shell and similar JNDI injection patterns 
]
