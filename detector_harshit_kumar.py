# Functional Style Implementation of PII Detection & Masking

import csv
import json
import re
import pandas as pd
import os
import sys


# Regex patterns for detecting PII
PII_PATTERNS = {
    'phone': [
        r'\b(?:\+91[-.\s]?)?[6-9]\d{9}\b',
        r'\b\d{10}\b'
    ],
    'email': [
        r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b'
    ],
    'aadhar': [
        r'\b\d{12}\b'
    ],
    'passport': [
        r'\b[A-Z]\d{7}\b'
    ],
    'upi_id': [
        r'\b[a-zA-Z0-9._-]+@[a-zA-Z0-9.-]+\b'
    ],
    'ip_address': [
        r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b'
    ],
    'pin_code': [
        r'\b[1-9]\d{5}\b'
    ]
}

# Fields to check explicitly
PII_FIELDS = {
    'name', 'first_name', 'last_name', 'customer_name', 'full_name',
    'phone', 'mobile', 'contact', 'telephone', 
    'email', 'email_id', 'mail',
    'address', 'location', 'addr',
    'aadhar', 'aadhaar', 'passport', 'pan',
    'upi_id', 'ip_address'
}


# ----------------- MASKING HELPERS -----------------
def mask_value(value, pii_type):
    """Mask different types of PII values."""
    if pii_type in ['phone', 'aadhar'] and len(value) >= 4:
        return f"{value[:2]}{'X' * (len(value) - 4)}{value[-2:]}"
    elif pii_type == 'email' and '@' in value:
        local, domain = value.split('@', 1)
        return f"{local[0]}{'X' * (len(local) - 1)}@{domain}"
    elif pii_type == 'ip_address':
        parts = value.split('.')
        if len(parts) == 4:
            return f"{parts[0]}.{parts[1]}.XXX.XXX"
    elif pii_type == 'passport' and len(value) > 1:
        return f"{value[0]}{'X' * (len(value) - 1)}"
    elif pii_type in ['name', 'address']:
        words = value.split()
        if len(words) > 1:
            return f"{words[0][0]}XXX {words[-1][0]}XXX"
        return "XXXX"
    return "[REDACTED]"


# ----------------- VALIDATION -----------------
def validate_pii(value, pii_type):
    """Extra validation for PII detection."""
    if pii_type == 'phone':
        digits = re.sub(r'\D', '', value)
        return 10 <= len(digits) <= 13
    elif pii_type == 'aadhar':
        return len(re.sub(r'\D', '', value)) == 12
    elif pii_type == 'email':
        return '@' in value and '.' in value.split('@')[-1]
    elif pii_type == 'pin_code':
        return len(value) == 6
    return True


# ----------------- DETECTION -----------------
def detect_pii_patterns(text):
    """Run regex patterns to find PII in a text string."""
    found_pii = []
    for pii_type, patterns in PII_PATTERNS.items():
        for pattern in patterns:
            matches = re.finditer(pattern, text, re.IGNORECASE)
            for match in matches:
                value = match.group()
                if validate_pii(value, pii_type):
                    found_pii.append((value, pii_type))
    return found_pii


def check_field_name(field_name):
    """Check if field name itself suggests PII."""
    return any(pii_field in field_name.lower() for pii_field in PII_FIELDS)


# ----------------- PROCESS JSON RECORD -----------------
def process_json_data(data):
    """Process JSON dict for PII masking."""
    has_pii = False
    redacted_data = {}

    for field_name, value in data.items():
        if not isinstance(value, str) or not value.strip():
            redacted_data[field_name] = value
            continue

        if check_field_name(field_name):
            if field_name.lower() in ['name', 'first_name', 'last_name', 'customer_name']:
                redacted_data[field_name] = mask_value(value, 'name')
                has_pii = True
            elif 'address' in field_name.lower():
                redacted_data[field_name] = mask_value(value, 'address')
                has_pii = True
            else:
                pii_found = detect_pii_patterns(value)
                redacted_value = value
                for pii_value, pii_type in pii_found:
                    redacted_value = redacted_value.replace(pii_value, mask_value(pii_value, pii_type))
                if pii_found:
                    has_pii = True
                redacted_data[field_name] = redacted_value
        else:
            pii_found = detect_pii_patterns(value)
            redacted_value = value
            for pii_value, pii_type in pii_found:
                redacted_value = redacted_value.replace(pii_value, mask_value(pii_value, pii_type))
            if pii_found:
                has_pii = True
            redacted_data[field_name] = redacted_value

    return redacted_data, has_pii


# ----------------- PROCESS CSV -----------------
def process_csv_file(input_file, output_file):
    results = []
    try:
        df = pd.read_csv(input_file)
        total_records = len(df)
        pii_count = 0

        print(f"Processing {total_records} records...")

        for index, row in df.iterrows():
            record_id = row['record_id']
            json_str = row['data_json']
            try:
                data = json.loads(json_str)
                redacted_data, has_pii = process_json_data(data)
                if has_pii:
                    pii_count += 1
                results.append({
                    'record_id': record_id,
                    'redacted_data_json': json.dumps(redacted_data),
                    'is_pii': has_pii
                })
            except json.JSONDecodeError:
                print(f"JSON error in record {record_id}")
                results.append({
                    'record_id': record_id,
                    'redacted_data_json': json_str,
                    'is_pii': False
                })

        output_df = pd.DataFrame(results)
        output_df.to_csv(output_file, index=False)

        print(f"\nCompleted!")
        print(f"Total records: {total_records}")
        print(f"Records with PII: {pii_count}")
        print(f"PII detection rate: {(pii_count/total_records)*100:.1f}%")
        print(f"Output saved to: {output_file}")

    except FileNotFoundError:
        print(f"File not found: {input_file}")
    except Exception as e:
        print(f"Error: {e}")


# ----------------- MAIN -----------------
if __name__ == "__main__":
    if len(sys.argv) > 1:
        input_file = sys.argv[1]
    else:
        input_file = "iscp_pii_dataset.csv"
    output_file = "redacted_output_functional.csv"

    process_csv_file(input_file, output_file)
