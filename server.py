#!/usr/bin/env python3
import json
import re
import sqlite3
from datetime import datetime, timezone
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse


ROOT_DIR = Path(__file__).resolve().parent
DB_PATH = ROOT_DIR / "scans.db"
HOST = "127.0.0.1"
PORT = 8000


def init_db() -> None:
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                file_name TEXT NOT NULL,
                file_type TEXT NOT NULL,
                ocr_language TEXT NOT NULL,
                scan_all_pages INTEGER NOT NULL,
                auto_enhanced INTEGER NOT NULL,
                extracted_text TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS extracted_details (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                field_name TEXT NOT NULL,
                field_value TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (scan_id) REFERENCES scans(id)
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS persons (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                person_index INTEGER NOT NULL,
                first_name TEXT,
                last_name TEXT,
                full_name TEXT,
                date_of_birth TEXT,
                email TEXT,
                phone TEXT,
                address TEXT,
                city TEXT,
                state TEXT,
                zip_code TEXT,
                id_number TEXT,
                created_at TEXT NOT NULL,
                FOREIGN KEY (scan_id) REFERENCES scans(id)
            )
            """
        )
        conn.commit()


def parse_personal_info(extracted_text: str) -> list[tuple[str, str]]:
    text = extracted_text or ""
    results: list[tuple[str, str]] = []

    label_patterns = {
        "first_name": r"(?im)^\s*first\s*name\s*[:\-]\s*([A-Za-z][A-Za-z' -]{1,50})\s*$",
        "last_name": r"(?im)^\s*last\s*name\s*[:\-]\s*([A-Za-z][A-Za-z' -]{1,50})\s*$",
        "full_name": r"(?im)^\s*name\s*[:\-]\s*([A-Za-z][A-Za-z' -]{3,80})\s*$",
        "date_of_birth": r"(?im)^\s*(?:dob|date\s*of\s*birth)\s*[:\-]\s*([0-9]{1,2}[\/\-][0-9]{1,2}[\/\-][0-9]{2,4})\s*$",
        "address": r"(?im)^\s*address\s*[:\-]\s*([^\n]{5,140})\s*$",
        "city": r"(?im)^\s*city\s*[:\-]\s*([A-Za-z][A-Za-z' -]{2,60})\s*$",
        "state": r"(?im)^\s*state\s*[:\-]\s*([A-Za-z][A-Za-z' -]{2,60})\s*$",
        "zip_code": r"(?im)^\s*(?:zip|postal)\s*(?:code)?\s*[:\-]\s*([A-Za-z0-9 -]{3,12})\s*$",
        "id_number": r"(?im)^\s*(?:id|document|passport|license)\s*(?:number|no\.?)\s*[:\-]\s*([A-Za-z0-9\-]{4,30})\s*$",
    }

    for field_name, pattern in label_patterns.items():
        match = re.search(pattern, text)
        if match:
            value = match.group(1).strip()
            if value:
                results.append((field_name, value))

    email_matches = re.findall(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", text)
    for email in email_matches[:3]:
        results.append(("email", email.strip()))

    phone_matches = re.findall(r"(?:(?:\+?\d{1,3})?[\s.\-]?)?(?:\(?\d{3}\)?[\s.\-]?\d{3}[\s.\-]?\d{4})", text)
    for phone in phone_matches[:3]:
        clean_phone = phone.strip()
        if len(re.sub(r"\D", "", clean_phone)) >= 10:
            results.append(("phone", clean_phone))

    seen = set()
    unique_results: list[tuple[str, str]] = []
    for item in results:
        if item not in seen:
            seen.add(item)
            unique_results.append(item)
    return unique_results


def _match_first(pattern: str, text: str) -> str:
    match = re.search(pattern, text)
    return match.group(1).strip() if match else ""


def _match_all(pattern: str, text: str, limit: int = 3) -> list[str]:
    values = [m.strip() for m in re.findall(pattern, text)]
    clean_values = [v for v in values if v]
    seen = set()
    unique = []
    for value in clean_values:
        if value not in seen:
            seen.add(value)
            unique.append(value)
        if len(unique) >= limit:
            break
    return unique


def _parse_person_block(block: str) -> dict[str, str]:
    person = {
        "first_name": _match_first(r"(?im)^\s*first\s*name\s*[:\-]\s*([A-Za-z][A-Za-z' -]{1,50})\s*$", block),
        "last_name": _match_first(r"(?im)^\s*last\s*name\s*[:\-]\s*([A-Za-z][A-Za-z' -]{1,50})\s*$", block),
        "full_name": _match_first(r"(?im)^\s*name\s*[:\-]\s*([A-Za-z][A-Za-z' -]{3,80})\s*$", block),
        "date_of_birth": _match_first(r"(?im)^\s*(?:dob|date\s*of\s*birth)\s*[:\-]\s*([0-9]{1,2}[\/\-][0-9]{1,2}[\/\-][0-9]{2,4})\s*$", block),
        "address": _match_first(r"(?im)^\s*address\s*[:\-]\s*([^\n]{5,140})\s*$", block),
        "city": _match_first(r"(?im)^\s*city\s*[:\-]\s*([A-Za-z][A-Za-z' -]{2,60})\s*$", block),
        "state": _match_first(r"(?im)^\s*state\s*[:\-]\s*([A-Za-z][A-Za-z' -]{2,60})\s*$", block),
        "zip_code": _match_first(r"(?im)^\s*(?:zip|postal)\s*(?:code)?\s*[:\-]\s*([A-Za-z0-9 -]{3,12})\s*$", block),
        "id_number": _match_first(r"(?im)^\s*(?:id|document|passport|license)\s*(?:number|no\.?)\s*[:\-]\s*([A-Za-z0-9\-]{4,30})\s*$", block),
    }

    emails = _match_all(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", block, limit=1)
    phones = _match_all(r"(?:(?:\+?\d{1,3})?[\s.\-]?)?(?:\(?\d{3}\)?[\s.\-]?\d{3}[\s.\-]?\d{4})", block, limit=1)
    person["email"] = emails[0] if emails else ""
    person["phone"] = phones[0] if phones else ""

    if not person["full_name"] and (person["first_name"] or person["last_name"]):
        person["full_name"] = f"{person['first_name']} {person['last_name']}".strip()
    return person


def _is_person_empty(person: dict[str, str]) -> bool:
    keys = [
        "first_name",
        "last_name",
        "full_name",
        "date_of_birth",
        "email",
        "phone",
        "address",
        "city",
        "state",
        "zip_code",
        "id_number",
    ]
    return not any(person.get(key, "").strip() for key in keys)


def _merge_person_records(persons: list[dict[str, str]]) -> list[dict[str, str]]:
    merge_fields = [
        "first_name",
        "last_name",
        "full_name",
        "date_of_birth",
        "email",
        "phone",
        "address",
        "city",
        "state",
        "zip_code",
        "id_number",
    ]

    def normalize_name(person: dict[str, str]) -> str:
        full_name = (person.get("full_name") or "").strip().lower()
        if full_name:
            return full_name
        first = (person.get("first_name") or "").strip().lower()
        last = (person.get("last_name") or "").strip().lower()
        return f"{first} {last}".strip()

    def normalize_email(person: dict[str, str]) -> str:
        return (person.get("email") or "").strip().lower()

    def normalize_phone(person: dict[str, str]) -> str:
        return re.sub(r"\D", "", person.get("phone", ""))

    def are_same_person(a: dict[str, str], b: dict[str, str]) -> bool:
        name_a, name_b = normalize_name(a), normalize_name(b)
        email_a, email_b = normalize_email(a), normalize_email(b)
        phone_a, phone_b = normalize_phone(a), normalize_phone(b)

        if email_a and email_b and email_a == email_b:
            return True
        if phone_a and phone_b and phone_a == phone_b:
            return True
        if name_a and name_b and name_a == name_b:
            return True
        return False

    merged_people: list[dict[str, str]] = []

    for person in persons:
        matched_existing = None
        for existing in merged_people:
            if are_same_person(existing, person):
                matched_existing = existing
                break

        if matched_existing is None:
            merged_people.append(dict(person))
            continue

        for field_name in merge_fields:
            current_value = (matched_existing.get(field_name) or "").strip()
            incoming_value = (person.get(field_name) or "").strip()
            if not current_value and incoming_value:
                matched_existing[field_name] = incoming_value

        if not (matched_existing.get("full_name") or "").strip():
            first = (matched_existing.get("first_name") or "").strip()
            last = (matched_existing.get("last_name") or "").strip()
            if first or last:
                matched_existing["full_name"] = f"{first} {last}".strip()

    return merged_people


def parse_people(extracted_text: str) -> list[dict[str, str]]:
    text = extracted_text or ""
    sections = [s.strip() for s in re.split(r"\n\s*\n+", text) if s.strip()]
    candidate_sections = []

    for section in sections:
        if re.search(r"(?i)(first\s*name|last\s*name|date\s*of\s*birth|dob|email|phone|address|id\s*(number|no\.?))", section):
            candidate_sections.append(section)

    if not candidate_sections:
        first_name_positions = [m.start() for m in re.finditer(r"(?im)^\s*first\s*name\s*[:\-]", text)]
        if len(first_name_positions) > 1:
            for idx, start in enumerate(first_name_positions):
                end = first_name_positions[idx + 1] if idx + 1 < len(first_name_positions) else len(text)
                block = text[start:end].strip()
                if block:
                    candidate_sections.append(block)
        elif text.strip():
            candidate_sections = [text.strip()]

    persons = []
    for section in candidate_sections:
        person = _parse_person_block(section)
        if not _is_person_empty(person):
            persons.append(person)

    # fallback: still attempt full text once
    if not persons and text.strip():
        person = _parse_person_block(text)
        if not _is_person_empty(person):
            persons.append(person)

    persons = _merge_person_records(persons)

    # If exactly one person is detected, enrich with any missing global fields found in full text.
    if len(persons) == 1 and text.strip():
        global_person = _parse_person_block(text)
        for key, value in global_person.items():
            if value and not persons[0].get(key):
                persons[0][key] = value

    return persons


class OCRRequestHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(ROOT_DIR), **kwargs)

    def _send_json(self, payload: dict, status_code: int = 200) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handle_get_scans(self) -> None:
        try:
            with sqlite3.connect(DB_PATH) as conn:
                conn.row_factory = sqlite3.Row
                rows = conn.execute(
                    """
                    SELECT
                        id,
                        file_name,
                        file_type,
                        ocr_language,
                        scan_all_pages,
                        auto_enhanced,
                        extracted_text,
                        created_at
                    FROM scans
                    ORDER BY id DESC
                    LIMIT 100
                    """
                ).fetchall()
        except sqlite3.DatabaseError as exc:
            self._send_json({"error": f"Database error: {exc}"}, status_code=500)
            return

        scans = [
            {
                "id": row["id"],
                "fileName": row["file_name"],
                "fileType": row["file_type"],
                "ocrLanguage": row["ocr_language"],
                "scanAllPages": bool(row["scan_all_pages"]),
                "autoEnhanced": bool(row["auto_enhanced"]),
                "extractedText": row["extracted_text"],
                "createdAt": row["created_at"],
            }
            for row in rows
        ]
        self._send_json({"scans": scans}, status_code=200)

    def _handle_get_details(self) -> None:
        try:
            with sqlite3.connect(DB_PATH) as conn:
                conn.row_factory = sqlite3.Row
                rows = conn.execute(
                    """
                    SELECT
                        d.id,
                        d.scan_id,
                        s.file_name,
                        d.field_name,
                        d.field_value,
                        d.created_at
                    FROM extracted_details d
                    INNER JOIN scans s ON s.id = d.scan_id
                    ORDER BY d.id DESC
                    LIMIT 300
                    """
                ).fetchall()
        except sqlite3.DatabaseError as exc:
            self._send_json({"error": f"Database error: {exc}"}, status_code=500)
            return

        details = [
            {
                "id": row["id"],
                "scanId": row["scan_id"],
                "fileName": row["file_name"],
                "fieldName": row["field_name"],
                "fieldValue": row["field_value"],
                "createdAt": row["created_at"],
            }
            for row in rows
        ]
        self._send_json({"details": details}, status_code=200)

    def _handle_get_persons(self) -> None:
        try:
            with sqlite3.connect(DB_PATH) as conn:
                conn.row_factory = sqlite3.Row
                rows = conn.execute(
                    """
                    SELECT
                        p.id,
                        p.scan_id,
                        s.file_name,
                        p.person_index,
                        p.first_name,
                        p.last_name,
                        p.full_name,
                        p.date_of_birth,
                        p.email,
                        p.phone,
                        p.address,
                        p.city,
                        p.state,
                        p.zip_code,
                        p.id_number,
                        p.created_at
                    FROM persons p
                    INNER JOIN scans s ON s.id = p.scan_id
                    ORDER BY p.id DESC
                    LIMIT 300
                    """
                ).fetchall()
        except sqlite3.DatabaseError as exc:
            self._send_json({"error": f"Database error: {exc}"}, status_code=500)
            return

        persons = [
            {
                "id": row["id"],
                "scanId": row["scan_id"],
                "fileName": row["file_name"],
                "personIndex": row["person_index"],
                "firstName": row["first_name"],
                "lastName": row["last_name"],
                "fullName": row["full_name"],
                "dateOfBirth": row["date_of_birth"],
                "email": row["email"],
                "phone": row["phone"],
                "address": row["address"],
                "city": row["city"],
                "state": row["state"],
                "zipCode": row["zip_code"],
                "idNumber": row["id_number"],
                "createdAt": row["created_at"],
            }
            for row in rows
        ]
        self._send_json({"persons": persons}, status_code=200)

    def _handle_search_persons(self, first_name: str, last_name: str) -> None:
        first = (first_name or "").strip().lower()
        last = (last_name or "").strip().lower()
        if not first and not last:
            self._send_json({"error": "Provide firstName or lastName"}, status_code=400)
            return

        where_clauses = []
        params = []
        if first:
            where_clauses.append("LOWER(p.first_name) LIKE ?")
            params.append(f"%{first}%")
        if last:
            where_clauses.append("LOWER(p.last_name) LIKE ?")
            params.append(f"%{last}%")

        query = f"""
            SELECT
                p.id,
                p.scan_id,
                s.file_name,
                p.person_index,
                p.first_name,
                p.last_name,
                p.full_name,
                p.date_of_birth,
                p.email,
                p.phone,
                p.address,
                p.city,
                p.state,
                p.zip_code,
                p.id_number,
                p.created_at
            FROM persons p
            INNER JOIN scans s ON s.id = p.scan_id
            WHERE {' AND '.join(where_clauses)}
            ORDER BY p.id DESC
            LIMIT 200
        """

        try:
            with sqlite3.connect(DB_PATH) as conn:
                conn.row_factory = sqlite3.Row
                rows = conn.execute(query, params).fetchall()
        except sqlite3.DatabaseError as exc:
            self._send_json({"error": f"Database error: {exc}"}, status_code=500)
            return

        persons = [
            {
                "id": row["id"],
                "scanId": row["scan_id"],
                "fileName": row["file_name"],
                "personIndex": row["person_index"],
                "firstName": row["first_name"],
                "lastName": row["last_name"],
                "fullName": row["full_name"],
                "dateOfBirth": row["date_of_birth"],
                "email": row["email"],
                "phone": row["phone"],
                "address": row["address"],
                "city": row["city"],
                "state": row["state"],
                "zipCode": row["zip_code"],
                "idNumber": row["id_number"],
                "createdAt": row["created_at"],
            }
            for row in rows
        ]
        self._send_json({"persons": persons}, status_code=200)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path.startswith("/api/scans"):
            self._handle_get_scans()
            return
        if parsed.path.startswith("/api/details"):
            self._handle_get_details()
            return
        if parsed.path.startswith("/api/person-search"):
            query = parse_qs(parsed.query)
            first_name = query.get("firstName", [""])[0]
            last_name = query.get("lastName", [""])[0]
            self._handle_search_persons(first_name, last_name)
            return
        if parsed.path.startswith("/api/persons"):
            self._handle_get_persons()
            return
        super().do_GET()

    def do_POST(self) -> None:
        if self.path != "/api/scans":
            self._send_json({"error": "Not found"}, status_code=404)
            return

        content_length = int(self.headers.get("Content-Length", "0"))
        raw_body = self.rfile.read(content_length)

        try:
            payload = json.loads(raw_body.decode("utf-8"))
            scans = payload.get("scans", [])
            if not isinstance(scans, list) or not scans:
                raise ValueError("scans must be a non-empty list")
        except (json.JSONDecodeError, UnicodeDecodeError, ValueError) as exc:
            self._send_json({"error": f"Invalid request body: {exc}"}, status_code=400)
            return

        inserted_ids = []
        created_at = datetime.now(timezone.utc).isoformat()

        try:
            with sqlite3.connect(DB_PATH) as conn:
                cursor = conn.cursor()
                for scan in scans:
                    file_name = str(scan.get("fileName", "")).strip()
                    file_type = str(scan.get("fileType", "")).strip() or "application/octet-stream"
                    ocr_language = str(scan.get("ocrLanguage", "")).strip() or "eng"
                    scan_all_pages = 1 if bool(scan.get("scanAllPages")) else 0
                    auto_enhanced = 1 if bool(scan.get("autoEnhanced")) else 0
                    extracted_text = str(scan.get("extractedText", "")).strip()

                    if not file_name or not extracted_text:
                        raise ValueError("Each scan must include fileName and extractedText")

                    cursor.execute(
                        """
                        INSERT INTO scans (
                            file_name,
                            file_type,
                            ocr_language,
                            scan_all_pages,
                            auto_enhanced,
                            extracted_text,
                            created_at
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            file_name,
                            file_type,
                            ocr_language,
                            scan_all_pages,
                            auto_enhanced,
                            extracted_text,
                            created_at,
                        ),
                    )
                    scan_id = cursor.lastrowid
                    inserted_ids.append(scan_id)

                    extracted_details = parse_personal_info(extracted_text)
                    for field_name, field_value in extracted_details:
                        cursor.execute(
                            """
                            INSERT INTO extracted_details (
                                scan_id,
                                field_name,
                                field_value,
                                created_at
                            )
                            VALUES (?, ?, ?, ?)
                            """,
                            (scan_id, field_name, field_value, created_at),
                        )

                    people = parse_people(extracted_text)
                    for idx, person in enumerate(people, start=1):
                        cursor.execute(
                            """
                            INSERT INTO persons (
                                scan_id,
                                person_index,
                                first_name,
                                last_name,
                                full_name,
                                date_of_birth,
                                email,
                                phone,
                                address,
                                city,
                                state,
                                zip_code,
                                id_number,
                                created_at
                            )
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                scan_id,
                                idx,
                                person.get("first_name", ""),
                                person.get("last_name", ""),
                                person.get("full_name", ""),
                                person.get("date_of_birth", ""),
                                person.get("email", ""),
                                person.get("phone", ""),
                                person.get("address", ""),
                                person.get("city", ""),
                                person.get("state", ""),
                                person.get("zip_code", ""),
                                person.get("id_number", ""),
                                created_at,
                            ),
                        )
                conn.commit()
        except ValueError as exc:
            self._send_json({"error": str(exc)}, status_code=400)
            return
        except sqlite3.DatabaseError as exc:
            self._send_json({"error": f"Database error: {exc}"}, status_code=500)
            return

        with sqlite3.connect(DB_PATH) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                """
                SELECT
                    d.id,
                    d.scan_id,
                    s.file_name,
                    d.field_name,
                    d.field_value,
                    d.created_at
                FROM extracted_details d
                INNER JOIN scans s ON s.id = d.scan_id
                WHERE d.scan_id IN ({})
                ORDER BY d.id DESC
                """.format(",".join("?" for _ in inserted_ids)),
                inserted_ids,
            ).fetchall() if inserted_ids else []

        details = [
            {
                "id": row["id"],
                "scanId": row["scan_id"],
                "fileName": row["file_name"],
                "fieldName": row["field_name"],
                "fieldValue": row["field_value"],
                "createdAt": row["created_at"],
            }
            for row in rows
        ]

        persons = []
        if inserted_ids:
            with sqlite3.connect(DB_PATH) as conn:
                conn.row_factory = sqlite3.Row
                person_rows = conn.execute(
                    """
                    SELECT
                        p.id,
                        p.scan_id,
                        s.file_name,
                        p.person_index,
                        p.first_name,
                        p.last_name,
                        p.full_name,
                        p.date_of_birth,
                        p.email,
                        p.phone,
                        p.address,
                        p.city,
                        p.state,
                        p.zip_code,
                        p.id_number,
                        p.created_at
                    FROM persons p
                    INNER JOIN scans s ON s.id = p.scan_id
                    WHERE p.scan_id IN ({})
                    ORDER BY p.id DESC
                    """.format(",".join("?" for _ in inserted_ids)),
                    inserted_ids,
                ).fetchall()
            persons = [
                {
                    "id": row["id"],
                    "scanId": row["scan_id"],
                    "fileName": row["file_name"],
                    "personIndex": row["person_index"],
                    "firstName": row["first_name"],
                    "lastName": row["last_name"],
                    "fullName": row["full_name"],
                    "dateOfBirth": row["date_of_birth"],
                    "email": row["email"],
                    "phone": row["phone"],
                    "address": row["address"],
                    "city": row["city"],
                    "state": row["state"],
                    "zipCode": row["zip_code"],
                    "idNumber": row["id_number"],
                    "createdAt": row["created_at"],
                }
                for row in person_rows
            ]

        self._send_json(
            {"message": "Scans saved", "insertedIds": inserted_ids, "details": details, "persons": persons},
            status_code=201,
        )


def main() -> None:
    init_db()
    server = ThreadingHTTPServer((HOST, PORT), OCRRequestHandler)
    print(f"Server running at http://{HOST}:{PORT}")
    print(f"SQLite database: {DB_PATH}")
    server.serve_forever()


if __name__ == "__main__":
    main()
