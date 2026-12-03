import os
from egress.parser import load_config_text
from egress.filter import filter_domain

def main():
    config_path = os.path.join(os.path.dirname(__file__), 'config.json')
    with open(config_path, 'r') as f:
        config_text = f.read()
    
    config = load_config_text(config_text)
    
    domains = [
        'google.com',
        'example.com',
        'github.com',
        'stackoverflow.com',
        'invalid-domain-12345.com'
    ]
    
    for domain in domains:
        verdict = filter_domain(domain, config)
        print(f"{domain:30} -> {verdict}")

if __name__ == '__main__':
    main()
