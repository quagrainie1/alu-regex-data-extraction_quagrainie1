# alu-regex-data-extraction

this program reads a text file and uses regex to pull out specific data from it. i also added security checks so dangerous lines get skipped before anything runs.

## how to run

```bash
python3 src/main.py
```

needs python 3. output gets saved to output/sample-output.json

## folder structure

```
alu-regex-data-extraction/
├── input/
│   └── raw-text.txt
├── src/
│   └── main.py
├── output/
│   └── sample-output.json
└── README.md
```

## what it extracts

- emails , split into alu ones and the rest
- credit card numbers
- phone numbers
- urls
- currency amounts in dollars and rwf

## alu emails

checks for these three domains:
- @alueducation.com
- @alumni.alueducation.com
- @si.alueducation.com

i used $ at the end of the pattern so something like @alueducation.com.fake doesnt get matched as an alu email

## security

before extracting anything it goes through each line and skips ones that look dangerous. things like script tags , DROP TABLE and sql comment syntax. the skipped lines still show up in the output so nothing just disappears.

emails and cards are masked before saving , i dont see a reason to leave sensitive data sitting in the output file.

## credit cards

used the luhn algorithm to check if numbers are actually valid. i looked it up , its a checksum that card networks use to verify numbers. the test input has valid and invalid ones so you can see both in the output.

## notes

works for the formats in the test file. not 100% sure it handles every possible phone format but it gets all the ones in the input correctly.
