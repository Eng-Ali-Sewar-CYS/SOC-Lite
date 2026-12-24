# SOC-Lite

**Local security event dashboard | لوحة عمليات أمنية مصغرة**

Convert a normalized JSON event feed into an offline, self-contained HTML dashboard with severity counts, category distribution and a UTC event timeline. All imported text is escaped before rendering.

## Run
Python 3.10+, no dependencies.

```bash
python soc_lite.py examples/events.json --output report.html
python -m unittest discover -s tests -v
```

Open report.html in any browser. The example uses synthetic data. Required event fields: timestamp (ISO 8601 with timezone), severity (critical/high/medium/low/info), source, category, message.

## Limitations
A teaching prototype for local event review, not a SIEM. It does not collect live logs, perform alert correlation or validate source severity. Generated reports may contain sensitive data and should be kept private.

## بالعربية
يحول مجموعة أحداث أمنية موحدة إلى لوحة HTML محلية تعرض مستويات الخطورة والإحصائيات وتسلسل الأحداث، دون الاعتماد على خدمات خارجية.

Maintainer: [Eng-Ali-Sewar-CYS](https://github.com/Eng-Ali-Sewar-CYS)

