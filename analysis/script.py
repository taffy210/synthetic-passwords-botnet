import re
import math
from collections import Counter

def shannon_entropy(s):
    if not s: return 0.0
    p, lns = Counter(s), float(len(s))
    return -sum(count/lns * math.log2(count/lns) for count in p.values())

def pw_pattern(pw):
    if re.search(r'(19|20)\d{2}$', pw): return 'ends_with_year'
    if re.match(r'(qwerty|asdf|zxcv|1234|password)', pw, re.I): return 'keyboard/simple'
    if pw.isdigit(): return 'digits'
    if pw.islower(): return 'lowercase'
    if pw.isalnum(): return 'alphanumeric'
    if any(c in pw for c in '!@#$%^&*()-_'): return 'alnum+special'
    return 'other'

def load_breach_set(rockyou_path):
    breach_set = set()
    with open(rockyou_path, 'r', errors='ignore') as f:
        for line in f:
            pw = line.strip()
            if pw: breach_set.add(pw)
    return breach_set

def process_file(pwfile, breach_set=None, out_prefix='out'):
    total = 0
    entropy_sum = 0.0
    entropy_min = float('inf')
    entropy_max = float('-inf')
    len_counter = Counter()
    pattern_counter = Counter()
    breach_count = 0

    with open(pwfile, 'r', errors='ignore') as f, \
         open(f"{out_prefix}_summary.csv", "w") as outf:
        outf.write("password,entropy,length,pattern,breached\n")
        for line in f:
            pw = line.strip()
            if not pw:
                continue
            total += 1
            e = shannon_entropy(pw)
            entropy_sum += e
            entropy_min = min(entropy_min, e)
            entropy_max = max(entropy_max, e)
            l = len(pw)
            len_counter[l] += 1
            pattern = pw_pattern(pw)
            pattern_counter[pattern] += 1
            breached = 0
            if breach_set is not None and pw in breach_set:
                breach_count += 1
                breached = 1
            # Only export sample passwords to the CSV to keep size reasonable
            if total <= 100000:
                outf.write(f"{pw},{e:.4f},{l},{pattern},{breached}\n")

    # Write overall summary
    with open(f"{out_prefix}_overall_stats.csv", "w") as fsum:
        fsum.write("total,avg_entropy,min_entropy,max_entropy,breach_count,breach_percent\n")
        if total == 0:
            fsum.write("0,0,0,0,0,0\n")
        else:
            fsum.write(f"{total},{entropy_sum/total:.4f},{entropy_min:.4f},{entropy_max:.4f},{breach_count},{100*breach_count/total:.4f}\n")

    with open(f"{out_prefix}_length_dist.csv", "w") as flen:
        flen.write("length,count,percent\n")
        for k in sorted(len_counter):
            flen.write(f"{k},{len_counter[k]},{100*len_counter[k]/total:.4f}\n")

    with open(f"{out_prefix}_pattern_dist.csv", "w") as fpat:
        fpat.write("pattern,count,percent\n")
        for p in pattern_counter:
            fpat.write(f"{p},{pattern_counter[p]},{100*pattern_counter[p]/total:.4f}\n")

    print(f"[+] {out_prefix}: {total} passwords processed.")
    print(f"    Entropy avg/min/max: {entropy_sum/total if total else 0:.3f}/{entropy_min if total else 0:.3f}/{entropy_max if total else 0:.3f}")
    print(f"    Breach matches: {breach_count} ({100*breach_count/total if total else 0:.3f}%)")

if __name__ == "__main__":
    # Path to breach set (e.g., rockyou10m.txt)
    breach_set = load_breach_set("pass10m.txt")
    process_file("justpw1.txt", breach_set, out_prefix="real")
    process_file("synth10m.txt", breach_set, out_prefix="synthetic")
