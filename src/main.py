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

# -- Helper functions --

def contains_threat(text):
    # Returns True if the text contains any known attack pattern
    for pattern in THREAT_PATTERNS:
        if re.search(pattern, text):
            return True
    return False

def mask_card(card_number):
    # Hides all but the last 4 digits — raw card numbers are never stored
    digits    = re.sub(r"\D", "", card_number)
    last_four = digits[-4:]
    return f"**** **** **** {last_four}"

def remove_duplicates(items):
    # Removes duplicates while keeping the original order
    seen   = set()
    result = []
    for item in items:
        if item not in seen:
            seen.add(item)
            result.append(item)
    return result

# -- Load input --

with open(INPUT_FILE, "r", encoding="utf-8") as f:
    raw_text = f.read()

# -- Security: skip any ticket block that contains hostile content --

ticket_ids = re.findall(r"--- TICKET #(\d+) ---", raw_text)
blocks     = re.split(r"--- TICKET #\d+ ---", raw_text)

flagged_tickets = []
safe_blocks     = []

for i, block in enumerate(blocks):
    if contains_threat(block):
        ticket_id = ticket_ids[i - 1] if i > 0 else "unknown"
        flagged_tickets.append(ticket_id)
        print(f"[SECURITY] Ticket #{ticket_id} flagged and excluded.")
    else:
        safe_blocks.append(block)

clean_text = "\n".join(safe_blocks)
print(f"[INFO] Processing {len(clean_text)} characters of clean text.\n")

# -- Extract: emails --
# Alumni and SI also match the base ALU pattern, so we filter them out of the staff list

all_emails = remove_duplicates(re.findall(EMAIL, clean_text))
alu_alumni = remove_duplicates(re.findall(ALU_ALUMNI, clean_text))
alu_si     = remove_duplicates(re.findall(ALU_SI, clean_text))

alu_staff = []
for email in re.findall(ALU_STAFF, clean_text):
    if email not in alu_alumni and email not in alu_si and email not in alu_staff:
        alu_staff.append(email)

# -- Extract: URLs --
# Trailing punctuation is stripped since sentences often end right after a URL

raw_urls = re.findall(URL, clean_text)

urls = []
for url in raw_urls:
    clean_url = url.rstrip(".,;)")
    if clean_url not in urls:
        urls.append(clean_url)

# -- Extract: credit cards (masked) --
# The raw number is masked immediately and never saved in plain text

raw_cards = re.findall(CREDIT_CARD, clean_text)

cards = []
for card in raw_cards:
    masked = mask_card(card)
    if masked not in cards:
        cards.append(masked)

# -- Extract: hashtags --
# Must start with a letter after #, so #123 and ##double are excluded

raw_hashtags = re.findall(HASHTAG, clean_text)

hashtags = []
for tag in raw_hashtags:
    hashtag = f"#{tag}"
    if hashtag not in hashtags:
        hashtags.append(hashtag)

# -- Extract: currency --

currency = remove_duplicates(re.findall(CURRENCY, clean_text))

# -- Build output --

output = {
    "security": {
        "flagged_tickets": flagged_tickets,
        "note": "Tickets above contained hostile patterns and were excluded from extraction."
    },
    "emails": {
        "all":        all_emails,
        "alu_staff":  alu_staff,
        "alu_alumni": alu_alumni,
        "alu_si":     alu_si,
    },
    "urls": urls,
    "credit_cards": {
        "note":   "All card numbers are masked. Raw values are never stored.",
        "masked": cards,
    },
    "hashtags": hashtags,
    "currency":  currency,
}

with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
    json.dump(output, f, indent=2, ensure_ascii=False)

# -- Summary --

print("=" * 50)
print(f"  Emails        : {len(all_emails)}  (staff: {len(alu_staff)}, alumni: {len(alu_alumni)}, SI: {len(alu_si)})")
print(f"  URLs          : {len(urls)}")
print(f"  Credit cards  : {len(cards)}  (masked)")
print(f"  Hashtags      : {len(hashtags)}")
print(f"  Currency      : {len(currency)}")
print(f"  Flagged ({len(flagged_tickets)})   : {flagged_tickets}")
print("=" * 50)
print(f"\n[DONE] Output saved to {OUTPUT_FILE}")