# scripts/download_nltk_data.py
import nltk
import ssl

# Handle SSL issues
try:
    _create_unverified_https_context = ssl._create_unverified_context
except AttributeError:
    pass
else:
    ssl._create_default_https_context = _create_unverified_https_context

# Download required NLTK data
downloads = [
    'punkt',
    'stopwords',
    'vader_lexicon',
    'wordnet',
    'averaged_perceptron_tagger'
]

for item in downloads:
    try:
        nltk.download(item, quiet=True)
        print(f"Successfully downloaded: {item}")
    except Exception as e:
        print(f"Error downloading {item}: {e}")

print("NLTK data download complete!")