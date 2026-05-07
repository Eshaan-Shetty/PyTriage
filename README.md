# PyTriage: Basic Digital Forensics & File Analysis Tool

## 📌 Overview
**PyTriage** is a Python-based mini-project designed for basic digital forensics and malware triage. In the world of cybersecurity, incident responders often need to quickly analyze suspicious files without executing them. PyTriage automates this initial triage process by analyzing files to extract crucial metadata, verify file integrity, and detect potential spoofing techniques used by malicious actors. This tool was created to demonstrate foundational concepts in cybersecurity and static file analysis.

## ✨ Features
* **Cryptographic Hashing:** Calculates the SHA-256 hash of a file to verify its integrity and checks it against a basic local blacklist of known malicious hashes.
* **File Signature Analysis (Magic Bytes):** Identifies the true file type and MIME type regardless of its file extension. Includes basic spoofing detection (e.g., catching a `.exe` disguised as a `.pdf`).
* **EXIF Metadata Extraction:** Extracts and displays hidden EXIF metadata from image files (e.g., `.jpg`, `.jpeg`), which can reveal location data, camera details, and software used.

## 🚀 How to Clone and Run

Follow these steps to get a copy of the project up and running on your local machine.

### 1. Clone the Repository
First, open your terminal or command prompt and clone the repository using Git:<br>
git clone [https://github.com/Eshaan-Shetty/pytriage.git](https://github.com/Eshaan-Shetty/pytriage.git)<br>
cd pytriage

## 🛠️ Prerequisites & Installation
This script requires **Python 3.x**. It is highly recommended to use a virtual environment, but you can install the dependencies globally.

## Install the required external libraries using `pip`:<br>
pip install python-magic Pillow

## 🚀 Usage
Run the script from your terminal by passing the target file as an argument:<br>
python pytriage.py <path_to_file>

## Example:
python pytriage.py sample_document.pdf

## 📂 Project Structure
* pytriage.py - The main Python script containing the triage logic.<br>
* Project_Presentation.pptx - A PowerPoint presentation detailing the project's goals, methodology, and results.<br>
* README.md - Project documentation and setup instructions.
