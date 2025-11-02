# Trusted domains that should rarely be marked as phishing
TRUSTED_DOMAINS = {
    # Major email providers
    'googlemail.com', 'google.com',
    'outlook.com', 'hotmail.com', 'live.com', 'microsoft.com',
    'icloud.com', 'me.com', 'mac.com',

    # Major companies
    'amazon.com', 'amazonaws.com',
    'facebook.com', 'meta.com',
    'apple.com',
    'linkedin.com',
    'twitter.com', 'x.com',

    # Financial institutions (add your banks)
    'paypal.com',
    'stripe.com',

    # Government
    'gov', 'govt.nz', 'ac.nz', 'edu',

    # Add your frequently contacted domains
    'yoobee.ac.nz',
    # Add more as needed
}


def is_trusted_domain(email_address: str) -> bool:
    """Check if email is from a trusted domain"""
    if not email_address or '@' not in email_address:
        return False

    try:
        domain = email_address.split('@')[1].lower()

        # Exact match
        if domain in TRUSTED_DOMAINS:
            return True

        # Check if subdomain of trusted domain
        for trusted in TRUSTED_DOMAINS:
            if domain.endswith('.' + trusted):
                return True

        return False
    except:
        return False


def extract_domain(email_address: str) -> str:
    """Extract domain from email address"""
    try:
        if '<' in email_address:
            # Handle "Name <email@domain.com>" format
            email_address = email_address.split('<')[1].split('>')[0]
        return email_address.split('@')[1].lower()
    except:
        return ""