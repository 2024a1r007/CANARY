# 🛡️ CANARY – Behaviour-Based Ransomware Early-Warning System

## 1. Project Overview

CANARY is a Python-based cybersecurity prototype designed to monitor file-system activity and identify potentially suspicious behaviour associated with ransomware.

It combines rule-based detection and machine learning techniques to analyse file activity, identify unusual behaviour, and generate early-warning alerts through a security dashboard.

## 2. Key Features

- Real-time file activity monitoring using Python Watchdog.
- Behaviour-based risk scoring using a rolling time window.
- Decoy-file monitoring and alert generation.
- Isolation Forest-based anomaly detection.
- Behavioural Random Forest classification.
- Hybrid detection combining rule-based and ML predictions.
- FastAPI backend for event communication.
- SQLite database for storing security events.
- Streamlit dashboard for security monitoring and event history.
- Machine learning evaluation using synthetic datasets.

## 3. Detection Components

CANARY currently uses three detection components:

### A. Rule-Based Detection

Assigns risk points to file-system activities.

- File modification: +1
- File rename or move: +2
- File deletion: +2
- Decoy-file activity: +5

The system uses accumulated risk scores and activity patterns to determine risk levels: LOW, MEDIUM, and HIGH.

### B. Isolation Forest

An unsupervised machine learning algorithm used to identify unusual file activity.

Input features:
- Number of modifications
- Number of renames
- Number of deletions
- File activity rate

### C. Behavioural Random Forest

A supervised machine learning model trained using labelled normal and suspicious file activity.

It analyses behavioural features such as:
- Time-based activity features
- Number of modifications
- Number of creations
- Number of deletions
- Number of renames
- Total activity
- Number of unique files
- Activity rate

The model helps identify deviations from learned normal and suspicious activity patterns.

**Note:** The Decoy-Aware Random Forest model is no longer part of the active monitoring pipeline. Decoy detection is handled by the rule-based component.

## 4. System Architecture

The project consists of the following components:

1. File Monitoring Module – monitors file-system events using Watchdog.
2. Detection Module – performs rule-based analysis and machine learning predictions.
3. FastAPI Backend – receives and processes monitoring events.
4. SQLite Database – stores security event records.
5. Streamlit Dashboard – displays event history, risk distribution, and ML evaluation information.

## 5. Technology Stack

| Component | Technology |
|---|---|
| Programming Language | Python |
| File Monitoring | Watchdog |
| Backend | FastAPI |
| Database | SQLite |
| Dashboard | Streamlit |
| Data Processing | Pandas, NumPy |
| Machine Learning | Scikit-learn |
| Model Storage | Joblib |
| API Communication | Requests |
| Version Control | Git and GitHub |

## 6. Project Structure

```text
CANARY/
│
├── data/
├── evaluation/
├── ml/
│   ├── behavior_model.pkl
│   ├── canary_model.pkl
│   ├── train_behavior_model.py
│   └── train_model.py
│
├── test_files/
├── api.py
├── dashboard.py
├── database.py
├── monitor.py
├── check_database.py
├── requirements.txt
└── README.md
```

## 7. Running the Project Locally

### Step 1: Clone the repository

```bash
git clone https://github.com/2024a1r007/CANARY.git
cd CANARY
```

### Step 2: Create a virtual environment

```bash
python -m venv venv
```

Activate it on Windows:

```powershell
.\venv\Scripts\Activate.ps1
```

### Step 3: Install dependencies

```bash
pip install -r requirements.txt
```

### Step 4: Start the FastAPI backend

```bash
uvicorn api:app --reload
```

### Step 5: Start the file monitor

Open another terminal:

```bash
python monitor.py
```

### Step 6: Start the dashboard

Open another terminal:

```bash
streamlit run dashboard.py
```

The dashboard can be accessed through the local Streamlit URL displayed in the terminal.

## 8. Machine Learning Evaluation

CANARY uses synthetic datasets to evaluate its machine learning models.

The evaluation considers:
- Accuracy
- Precision
- Recall
- F1-score
- False Positive Rate
- Confusion Matrix

The Isolation Forest evaluation currently reports:

- Accuracy: 69.0%
- Precision: 81.3%
- Recall: 50.0%
- F1-score: 0.619
- False Positive Rate: 11.5%

Behavioural Random Forest evaluation results should be added after verification.

These results represent experiments on synthetic data and do not establish real-world ransomware detection performance.

## 9. Limitations

- The prototype has been tested using dummy files and synthetic datasets.
- Machine learning performance may differ on real-world file activity.
- Detection alerts do not guarantee prevention of file modification or loss.
- The system requires further testing under different usage patterns.
- The current monitoring implementation is a prototype rather than a production-grade endpoint security solution.

## 10. Future Scope

- Improve behavioural profiling and anomaly detection.
- Evaluate the models using more representative datasets.
- Reduce false-positive alerts.
- Improve detection of suspicious activity that does not interact with decoy files.
- Enhance dashboard reporting and historical analysis.
- Explore persistent cloud database storage and deployment improvements.

## 11. Conclusion

CANARY demonstrates a hybrid approach to ransomware early warning by combining rule-based detection, anomaly detection, and behavioural machine learning.

By monitoring file activity and analysing behavioural patterns, the prototype aims to identify suspicious activity and provide timely alerts through a centralised security dashboard.

**Project Status:** Academic prototype under development.
