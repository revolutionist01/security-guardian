rule SG_Demo_Training_Pattern {
    meta:
        description = "Two classroom markers in a harmless text fixture"
        author = "Security Guardian"
        file_type = "text"
        severity = "review"
        date = "2026-12-17"
    strings:
        $header = "Security Guardian harmless fixture:"
        $lesson = "lesson=pattern-matching"
    condition:
        all of them
}
