
# PII Detection & Masking (Functional Style)

This project is a **Python-based tool** that automatically detects and masks Personally Identifiable Information (PII) in structured JSON data stored inside CSV files.  
It supports detection of multiple PII types such as phone numbers, emails, Aadhaar, passport numbers, UPI IDs, IP addresses, and more.

---

## 📌 Features
- Detects PII using **regular expressions (regex)** and field names.
- Supports masking for:
  - Phone numbers
  - Email addresses
  - Aadhaar numbers
  - Passport numbers
  - UPI IDs
  - IP addresses
  - Names & Addresses
- Validates detected PII (e.g., phone digits count, Aadhaar length, etc.).
- Works on JSON stored in a **CSV file**.
- Generates a **redacted CSV output** with masked values.
- Provides statistics (total records, PII records, detection rate).

---

## 🛠️ Requirements
Make sure you have **Python 3.8+** installed.

Install dependencies:
```bash
pip install pandas

Project Structure
├── detector_harshit_kumar.py #main script
├── iscp_pii_dataset.csv       # Input CSV file (default)
├── mermaid-diagram-2025-08-14   #diagram file
├── redacted_output_functional.csv  # Output CSV file (generated after run)
└── README.md                  # Documentation

Input CSV Format

Your input CSV should contain at least these two columns:

record_id → Unique identifier for the record

data_json → JSON string containing user/customer data

Example:

record_id,data_json
1,"{""name"": ""Rahul Sharma"", ""email"": ""rahul.sharma@example.com"", ""phone"": ""9876543210""}"
2,"{""customer_name"": ""Anita Verma"", ""upi_id"": ""anita123@okicici"", ""ip_address"": ""192.168.1.5""}"

Usage:
1. Run with default dataset
python3 detector_harshit_kumar.py

2. Run with custom dataset
python3 detector_harshit_kumar.py iscp_pii_dataset.csv

This will process iscp_pii_dataset.csv and save output to redacted_output_functional.csv.

Output Example
Input JSON:

{
  "name": "Rahul Sharma",
  "email": "rahul.sharma@example.com",
  "phone": "9876543210",
  "address": "123 MG Road, Delhi"
}

Redacted Output JSON:

{
  "name": "RXXX SXXX",
  "email": "rXXXXXXXXXXXX@example.com",
  "phone": "98XXXXXX10",
  "address": "1XXX DXXX"
}


Console Output Example

Processing 100 records...

Completed!
Total records: 100
Records with PII: 75
PII detection rate: 75.0%
Output saved to: redacted_output_functional.csv


Author
Harshit Kumar