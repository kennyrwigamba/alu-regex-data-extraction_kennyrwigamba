# ALU Regex Data Extraction

A Python program that extracts structured data from raw API text using regex, with basic security validation.

## What it extracts

- **Emails** — all addresses, with ALU staff / alumni / SI categorised separately
- **URLs** — http and https links only
- **Credit cards** — matched and immediately masked (last 4 digits only)
- **Hashtags** — valid tags starting with a letter
- **Currency** — amounts in $, £, €, ¥, ₦

## Security

Before extraction runs, the input is split into ticket blocks. Any block containing SQL injection, XSS, path traversal, template injection, or JNDI patterns is flagged and skipped. Credit card numbers are never stored in plain text.

## How to run

```bash
python src/main.py
```

Results are printed to the console and saved to `output/output.json`.

## Project structure

```
├── input/
│   └── raw-text.txt       # Raw API text used as input
├── src/
│   └── main.py            # Extraction and validation logic
├── output/
│   └── output.json        # Extracted results
└── README.md
```