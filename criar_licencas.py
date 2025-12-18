import json
import requests

BASE = "https://licencas.escoladigitalacessivel.com.br"
ADMIN = "COLE_AQUI_SEU_API_ADMIN_TOKEN"

def criar(product, prefix, count=600):
    r = requests.post(
        f"{BASE}/admin/v1/create_licenses",
        headers={"X-Admin-Token": ADMIN},
        json={"product": product, "prefix": prefix, "count": count, "max_activations": 2},
        timeout=25
    )
    r.raise_for_status()
    data = r.json()
    with open(f"licencas_{product}.json", "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    print("OK:", product, "criadas:", data["count"])

criar("primeconvert", "PCV", 600)
criar("miradownloader", "MIRA", 600)
