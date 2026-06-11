import re
import math
import csv
from collections import Counter, defaultdict

def shannon_entropy(s):
    if not s: return 0.0
    p, lns = Counter(s), float(len(s))
    return -sum(count/lns * math.log2(count/lns) for count in p.values())

def pw_pattern(pw):
    # Basic pattern classes (customize as needed)
    if re.search(r'(19|20)\d{2}$', pw): return 'ends_with_year'
    if re.match(r'(qwerty|asdf|zxcv|1234|password)', pw, re.I): return 'keyboard/simple'
    if pw.isdigit(): return 'digits'
    if pw.islower(): return 'lowercase'
    if pw.isalnum(): return 'alphanumeric'
    if any(c in pw for c in '!@#$%^&*()-_'): return 'alnum+special'
    return 'other'

def load_rockyou(path):
    with open(path, 'r', errors='ignore') as f:
        return set(line.strip() for line in f if line.strip())

def extract_passwords(filename, synthetic=False):
    with open(filename, 'r', errors='ignore') as f:
        for line in f:
            pw = line.strip()
            if not pw: continue
            if not synthetic:
                # Expect username:password
                parts = pw.split(':', 1)
                if len(parts) == 2:
                    pw = parts[1]
                else:
                    continue
            yield pw

def analyze_file(filename, out_prefix, rockyou_set=None, synthetic=False):
    pw_counter = Counter()
    entropy_vals = []
    len_counter = Counter()
    pattern_counter = Counter()
    breach_count = 0
    passwords = []

    for pw in extract_passwords(filename, synthetic):
        pw = pw.strip()
        if not pw: continue
        passwords.append(pw)
        pw_counter[pw] += 1
        entropy_vals.append(shannon_entropy(pw))
        len_counter[len(pw)] += 1
        pattern_counter[pw_pattern(pw)] += 1
        if rockyou_set is not None and pw in rockyou_set:
            breach_count += 1

    total = len(passwords)
    # Top 10
    top10 = pw_counter.most_common(10)
    with open(f'{out_prefix}_top10.csv', 'w', newline='') as csvfile:
        writer = csv.writer(csvfile)
        writer.writerow(['Password', 'Count', 'Percent'])
        for pw, count in top10:
            writer.writerow([pw, count, 100*count/total])

    # Entropy + Length
    with open(f'{out_prefix}_entropy.csv', 'w', newline='') as csvfile:
        writer = csv.writer(csvfile)
        writer.writerow(['Password', 'Entropy', 'Length'])
        for pw, e in zip(passwords, entropy_vals):
            writer.writerow([pw, e, len(pw)])

    # Length distribution
    with open(f'{out_prefix}_length_dist.csv', 'w', newline='') as csvfile:
        writer = csv.writer(csvfile)
        writer.writerow(['Length', 'Count', 'Percent'])
        for l, count in sorted(len_counter.items()):
            writer.writerow([l, count, 100*count/total])

    # Pattern distribution
    with open(f'{out_prefix}_pattern_dist.csv', 'w', newline='') as csvfile:
        writer = csv.writer(csvfile)
        writer.writerow(['Pattern', 'Count', 'Percent'])
        for p, count in pattern_counter.items():
            writer.writerow([p, count, 100*count/total])

    # Breach rate
    with open(f'{out_prefix}_breach_rate.csv', 'w', newline='') as csvfile:
        writer = csv.writer(csvfile)
        writer.writerow(['Total', 'Breach_Matches', 'Breach_Percent'])
        writer.writerow([total, breach_count, 100*breach_count/total if total else 0])

    print(f"[+] {out_prefix}: {total} passwords processed.")

if __name__ == '__main__':
    # --- Adjust paths as needed ---
    # Download and unzip rockyou2021.txt to current dir
    rockyou_set = load_rockyou('rockyou2021.txt')
    analyze_file('pass.txt', 'real', rockyou_set=rockyou_set, synthetic=False)
    analyze_file('synthetic.txt', 'synthetic', rockyou_set=rockyou_set, synthetic=True)
    print("[*] All done! Now import CSVs into Excel for graphs.")
