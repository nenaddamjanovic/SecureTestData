"""Rule-based NER: spaCy EntityRuler za poznata imena + regex za email/telefon."""

import re

EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
PHONE = re.compile(r"\+\d{1,3}(?:[ -]?\d){7,12}")


class TextRedactor:
    def __init__(self, names):
        import spacy
        self.nlp = spacy.blank("xx")
        ruler = self.nlp.add_pipe("entity_ruler")
        patterns = []
        for name in names:
            patterns.append({"label": "PERSON", "pattern": name})
        ruler.add_patterns(patterns)

    def redact(self, text):
        doc = self.nlp(text)
        result = text
        for entity in reversed(doc.ents):
            if entity.label_ == "PERSON":
                result = result[:entity.start_char] + "[PERSON]" + result[entity.end_char:]
        result = EMAIL.sub("[EMAIL]", result)
        result = PHONE.sub("[PHONE]", result)
        return result
