import re
import json
import os


with open("input/raw-text.txt", "r") as f:
    raw = f.read()


# dont want dangerous lines getting into the extraction
dangerous = [
    r"<script",
    r"DROP\s+TABLE",
    r"--\s*$",
    r"document\.cookie"
]

safe_lines = []
bad_lines = []

for line in raw.splitlines():
    found = False
    for d in dangerous:
        if re.search(d, line, re.IGNORECASE):
            found = True
            break
    if found:
        bad_lines.append(line.strip())
    else:
        safe_lines.append(line)

clean_text = "\n".join(safe_lines)


# patterns
# took a while to get these right

email_pattern = r"[a-zA-Z0-9_.+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}"

# 4 groups of 4 digits , spaces or dashes between them are optional
card_pattern = r"\b\d{4}[\s\-]?\d{4}[\s\-]?\d{4}[\s\-]?\d{4}\b"

# international ones start with + , local ones start with 07 or 01
phone_pattern = r"(\+\d{1,3}[\s\-]?\d{1,4}[\s\-]?\d{3}[\s\-]?\d{3,5}|\b0[17]\d{2}[\s\-]?\d{3}[\s\-]?\d{3}\b)"

url_pattern = r"https?://[^\s\'\"\)\]>]+"

# dollars and rwf , TODO not sure this catches every case
currency_pattern = r"(\$\d{1,3}(?:,\d{3})*(?:\.\d{2})?|RWF\s?\d{1,3}(?:,\d{3})*)"


emails = re.findall(email_pattern, clean_text)
cards = re.findall(card_pattern, clean_text)
phones = re.findall(phone_pattern, clean_text)
urls = re.findall(url_pattern, clean_text)
currency = re.findall(currency_pattern, clean_text)

print(emails)


# split into alu and non alu
# anchored with $ so alueducation.com.fake doesnt pass
alu_emails = []
other_emails = []

for e in emails:
    if re.search(r"@alueducation\.com$", e, re.IGNORECASE):
        alu_emails.append(e)
    elif re.search(r"@alumni\.alueducation\.com$", e, re.IGNORECASE):
        alu_emails.append(e)
    elif re.search(r"@si\.alueducation\.com$", e, re.IGNORECASE):
        alu_emails.append(e)
    else:
        other_emails.append(e)


def hide_email(email):
    local = email.split("@")[0]
    domain = email.split("@")[1]
    if len(local) <= 2:
        hidden = local[0] + "*"
    else:
        hidden = local[0] + ("*" * (len(local) - 2)) + local[-1]
    return hidden + "@" + domain


alu_emails = list(dict.fromkeys([hide_email(e) for e in alu_emails]))
other_emails = list(dict.fromkeys([hide_email(e) for e in other_emails]))


# luhn checks if the card number is real or just random digits
# i looked this up , its a checksum card networks use to verify numbers
# basically double every second digit from the right then sum everything
def check_luhn(card_number):
    digits = [int(d) for d in re.sub(r"\D", "", card_number)]
    digits.reverse()
    total = 0
    for i in range(len(digits)):
        n = digits[i]
        if i % 2 == 1:
            n = n * 2
            if n > 9:
                n = n - 9
        total = total + n
    if total % 10 == 0:
        return True
    else:
        return False


def mask_card(card):
    # dont see a reason to show the full number in the output
    nums = re.sub(r"\D", "", card)
    masked = "**** **** **** " + nums[-4:]
    return masked


valid_cards = []
invalid_cards = []

for c in cards:
    result = check_luhn(c)
    if result == True:
        valid_cards.append(mask_card(c))
    else:
        invalid_cards.append(mask_card(c))

valid_cards = list(dict.fromkeys(valid_cards))
invalid_cards = list(dict.fromkeys(invalid_cards))

print("valid:", valid_cards)


phone_list = list(dict.fromkeys([p.strip() for p in phones]))


# flag anything that looks sketchy
suspicious_words = ["phishing", "fake", "totally-legit", "free-money", "evil"]
clean_urls = []
flagged_urls = []

for u in urls:
    u = u.rstrip(".,)")
    if any(word in u.lower() for word in suspicious_words):
        flagged_urls.append(u)
    else:
        clean_urls.append(u)

clean_urls = list(dict.fromkeys(clean_urls))
currency = list(dict.fromkeys(currency))


result = {
    "security": {
        "skipped_lines": bad_lines,
        "flagged_urls": flagged_urls
    },
    "emails": {
        "alu": alu_emails,
        "other": other_emails
    },
    "credit_cards": {
        "valid": valid_cards,
        "invalid": invalid_cards,
        "note": "masked - only last 4 digits shown"
    },
    "phones": phone_list,
    "urls": clean_urls,
    "currency": currency
}

with open("output/sample-output.json", "w") as f:
    json.dump(result, f, indent=2)

print("done")
print(len(alu_emails), "alu emails")
print(len(other_emails), "other emails")
print("valid cards:", len(valid_cards))
print("invalid cards -", len(invalid_cards))
print(len(phone_list), "phones")
print(len(clean_urls), "urls")
print(len(currency), "currency amounts")
print(len(bad_lines), "lines were skipped")
