import argparse
import idna
import re
import yaml
from typing import Dict, List

# --- Configuration (Load Homoglyph Map) ---

CONFIG_PATH = 'similar_chars.yaml'

# --- Corrected load_and_create_reverse_map function ---

def load_and_create_reverse_map(path: str) -> Dict[str, str]:
    """Loads the homoglyph map and creates a reverse mapping (Imposter -> Target ASCII)."""
    try:
        # Load with UTF-8 encoding
        with open(path, 'r', encoding='utf-8') as file:
            homoglyph_map = yaml.safe_load(file)['similar_chars']
    except Exception as e:
        print(f"Error loading config file '{path}': {e}")
        return {}

    reverse_map = {}
    for ascii_char, unicode_list in homoglyph_map.items():
        for char in unicode_list:
            # 1. Ensure the character is not the target itself (already fixed in your list)
            # 2. **CRITICAL FIX:** Only map characters that are NOT standard ASCII (ord(char) > 127).
            #    This filters out 'l', 'I', '1', etc., which should be treated as normal.
            if ord(char) > 127:
                reverse_map[char] = ascii_char
                
    return reverse_map

# Re-run your program with this corrected function.

REVERSE_MAP = load_and_create_reverse_map(CONFIG_PATH)

# --- Detector Function ---

def punycode_detector(suspect_url: str, target_domain: str) -> str:
    """
    Detects Punycode homograph attacks by normalizing the suspect_url and 
    checking if it impersonates the target_domain.
    """
    
    # 1. Normalize the Target Domain (get base name without TLD/protocol)
    # The target domain must be normalized to its base name for comparison.
    target_match = re.search(r'(?:https?://)?(?:www\.)?([^/.]+)', target_domain)
    if not target_match:
        return f"[FAIL] Could not parse a valid base name from the TARGET domain: {target_domain}"
    
    # Extract the base name (e.g., 'onmeridian' from 'onmeridian.com')
    target_base = target_match.group(1).lower()

    # 2. Extract and Decode the Suspect Domain
    suspect_match = re.search(r'(?:https?://)?(?:www\.)?([^/]+)', suspect_url)
    if not suspect_match:
        return f"[FAIL] Could not parse domain from SUSPECT URL: {suspect_url}"
        
    domain_to_check = suspect_match.group(1).split(':')[0].lower()

    if domain_to_check.startswith("xn--"):
        try:
            unicode_domain = idna.decode(domain_to_check)
            print(f"  -> Punycode Detected. Decoded to: {unicode_domain}")
        except idna.IDNAError:
            return "❌ **ERROR.** Invalid Punycode format in suspect URL."
    else:
        unicode_domain = domain_to_check

    # 3. Normalize the Suspect Domain (Reverse Homoglyph Mapping)
    normalized_domain = ""
    is_homoglyph_used = False
    
    # In main.py, around line 70:

    for char in unicode_domain:
        if char in REVERSE_MAP:
            # FIX: Explicitly convert to string to prevent TypeErrors 
            # if the YAML map accidentally contains an integer.
            normalized_domain += str(REVERSE_MAP[char])
            is_homoglyph_used = True
        else:
            normalized_domain += char

    # 4. Final Verdict: Comparison
    
    # Extract the base name from the normalized suspect domain
    normalized_suspect_base = normalized_domain.rsplit('.', 1)[0]
    
    if not is_homoglyph_used:
        # If no homoglyphs were used, it can't be a homograph attack.
        return "✅ **CLEAN.** Standard ASCII or legitimate non-homoglyph IDN used."

    # Compare the normalized base name against the target base name
    if normalized_suspect_base == target_base:
        return f"🚨 **ATTACK CONFIRMED!** Impersonates '{target_domain}' (Base: {target_base}) using homoglyphs in URL: {unicode_domain}"
    else:
        # Homoglyphs used, but it's not impersonating the target we're checking against.
        return f"⚠️ **SUSPICIOUS.** Uses homoglyphs (normalized to '{normalized_suspect_base}'), but does not match the target '{target_base}'."


# --- Main Execution Block ---

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Punycode Homograph Attack Detector (Flexible Target).")
    
    # Argument for the suspicious URL (the one to be checked)
    parser.add_argument("suspect_url", help="The suspicious URL (e.g., 'http://xn--80ak6aa92e.com/').")
    
    # New argument for the legitimate target domain (the brand to protect)
    parser.add_argument("--target-domain", required=True, help="The legitimate brand domain to check against (e.g., 'apple.com' or just 'apple').")
    
    args = parser.parse_args()
    
    print(f"--- Detector Running ---")
    print(f"SUSPECT URL: {args.suspect_url}")
    print(f"TARGET DOMAIN: {args.target_domain}")
    
    result = punycode_detector(args.suspect_url, args.target_domain)
    
    print("\n--- Detection Result ---")
    print(result)