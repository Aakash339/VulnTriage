"""Separate CSV export for unconfirmed potential exposure assessments."""

import csv
import io
import json

FIELDS = ("package", "ecosystem", "declared_constraint", "source_file", "advisory_id",
          "affected_evidence", "status", "reason", "retrieval_complete", "limitations")


def generate_exposure_csv(records):
    output = io.StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow(FIELDS)
    for record in records if isinstance(records, list) else []:
        if not isinstance(record, dict):
            continue
        row = []
        for field in FIELDS:
            value = record.get(field, "")
            text = json.dumps(value, ensure_ascii=False) if isinstance(value, (list, dict)) else str(value)
            if text.lstrip().startswith(("=", "+", "-", "@")) or text.startswith(("\t", "\r", "\n")):
                text = "'" + text
            row.append(text)
        writer.writerow(row)
    return output.getvalue().encode("utf-8")
