# FRACTURE machine-readable static report · schema 1

`FRACTURE.exe --inspect-json <file> <new-output.json>`

The command reads one explicitly selected regular local file (maximum 256 MiB), computes whole-file SHA-256, performs the same bounded offline static analysis as `--inspect`, then exclusively creates a UTF-8 JSON report (maximum 2 MiB). Exit 0 means report creation succeeded; 2 means an input/analysis/output error. An earlier output is never replaced. No input execution, archive extraction, external engine scan or reputation request.

Stable top-level fields in schema 1:
- `schema_version`, `application`, `application_version`, `analysis_mode`
- `execution`, `external_scanners`, `external_reputation`: explicit evidence state
- `safety_verdict`: always `not_established` in this static-only entry point
- `catalog_version`, `catalog_public_record_count`, `catalog_source_reported_behavior_records`, `catalog_distinct_family_labels`, `exact_known_sha256_match`, `public_advisory` (exact public record or null, including optional cited high-level effects; legacy match can have no public record)
- `limitations`: plain explanatory strings
- `report`: structured static evidence, including sanitized filename, size, whole-file digest, file kind, optional bounded PE/disassembly/ZIP/text metadata and matching indicator labels. Optional properties are null or omitted as appropriate. Additional report evidence fields may be added in later app releases; readers should ignore unfamiliar properties, not convert them into positive or negative verdicts.

The report is not signed, is not a safety certificate and may contain user-provided filenames or archive-entry names; share only intentionally. It contains no extracted executable bytes, no API key, no command execution output, and no whole input path from the file selection. No match is not evidence of cleanliness.

An independent offline integrity-only mode:
`FRACTURE.exe --verify-hash <file> <expected-sha256> <new-output.txt> en`
This reads and hashes bytes without parsing their format. The expected digest must be exactly 64 hexadecimal characters and come from a trusted source. 0 = recorded match; 3 = recorded mismatch; 2 = failure. The record does not establish a publisher or file safety.

## RU

JSON-отчёт предназначен для собственного учёта проверок и интеграции в инструменты анализа. Поля фиксируют реальные наблюдения, а не результаты вымышленной песочницы. Не отправляйте отчёт с личными именами файлов без согласия владельца. Обнаруженные совпадения хеша не гарантируют полную проверку. Режим `--verify-hash` проверяет только совпадение с предоставленной контрольной суммой.
