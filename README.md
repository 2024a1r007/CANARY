# 🛡️ CANARY – Behaviour-Based Ransomware Early-Warning System



CANARY is an academic cybersecurity prototype that monitors file-system activity to identify potentially suspicious behaviour and generate early-warning alerts.



It combines rule-based detection, decoy-file monitoring, and Machine Learning (ML) to identify unusual file-activity patterns.



## 🎯 Project Objectives



\- Monitor file activity and identify suspicious patterns.

\- Detect interactions with a decoy file.

\- Use ML to distinguish normal activity from unusual activity.

\- Generate alerts when potentially suspicious behaviour is detected.

\- Store security events and display them through a monitoring dashboard.



## ✨ Key Features



\- \*\*Real-time file monitoring:\*\* Uses Python Watchdog to monitor file creation, modification, deletion, and rename/move events.

\- \*\*Rule-based detection:\*\* Assigns risk points to monitored file activities.

\- \*\*Decoy-file detection:\*\* Generates an alert when the designated decoy file is affected.

\- \*\*Isolation Forest:\*\* Identifies anomalous file-activity patterns.

\- \*\*Decoy-aware Random Forest:\*\* Classifies activity using behavioural features and decoy interaction.

\- \*\*Behavioural ML detection:\*\* Analyses activity volume, file operations, and time-based features to identify unusual patterns.

\- \*\*Hybrid detection:\*\* Combines rule-based and ML predictions.

\- \*\*Windows alerts:\*\* Displays alerts when suspicious activity is detected.

\- \*\*Security dashboard:\*\* Displays live monitoring information, event history, and ML evaluation.

\- \*\*Event storage:\*\* Uses SQLite to preserve detected security events.



## 🧠 Detection Architecture



CANARY uses multiple detection approaches:



### 1. Rule-Based Detection



File activities receive risk points:



| Activity | Risk points |

|---|---:|

| File modification | +1 |

| File rename/move | +2 |

| File deletion | +2 |

| Decoy-file interaction | +5 |



The system evaluates activity within a rolling 10-second window and assigns LOW, MEDIUM, or HIGH risk.



### 2. Machine Learning Detection



CANARY integrates three trained ML models:



| Model | Purpose |

|---|---|

| Isolation Forest | Detects anomalous file activity |

| Decoy-Aware Random Forest | Classifies suspicious activity using decoy-related features |

| Behavioural Random Forest | Identifies unusual file-activity patterns |



### 3. Behavioural Analysis



The behavioural model considers features such as:



\- Number of file modifications

\- Number of file creations

\- Number of file deletions

\- Number of file renames

\- Total file activity

\- Number of unique files

\- Activity rate

\- Time-based features



The model predicts whether the observed activity resembles normal or suspicious behaviour.



### 4. Hybrid Detection and Alerts



The monitoring system combines rule-based results and ML predictions to determine the final risk level.



When suspicious activity is identified, CANARY generates a Windows alert and records the event through its backend API.



## 🏗️ System Architecture



```text

&#x20;            File System Activity

&#x20;                     |

&#x20;                     v

&#x20;            Watchdog Monitoring

&#x20;                     |

&#x20;                     v

&#x20;             Feature Extraction

&#x20;                     |

&#x20;         +-----------+-----------+

&#x20;         |           |           |

&#x20;         v           v           v

&#x20;      Rule-Based  Isolation   Decoy-Aware

&#x20;      Detection   Forest      Random Forest

&#x20;         |           |           |

&#x20;         |           +-----------+

&#x20;         |                       |

&#x20;         |               Behavioural ML

&#x20;         |                       |

&#x20;         +-----------+-----------+

&#x20;                     |

&#x20;                     v

&#x20;              Hybrid Detection

&#x20;                     |

&#x20;                     v

&#x20;              Risk Assessment

&#x20;                     |

&#x20;             +-------+-------+

&#x20;             |               |

&#x20;             v               v

&#x20;         Windows Alert    FastAPI

&#x20;                             |

&#x20;                             v

&#x20;                        SQLite Database

&#x20;                             |

&#x20;                             v

&#x20;                      Streamlit Dashboard

```



## 🛠️ Technology Stack



| Technology | Usage |

|---|---|

| Python | Main programming language |

| Watchdog | File-system monitoring |

| Scikit-learn | Machine Learning models |

| Pandas and NumPy | Dataset processing and feature preparation |

| FastAPI | Backend API |

| SQLite | Security event storage |

| Streamlit | Monitoring dashboard |

| Joblib | Saving and loading trained ML models |



## 📁 Project Structure



```text

CANARY/

│

├── data/

│   ├── canary\_dataset.csv

│   ├── behavior\_training\_dataset.csv

│   ├── behavior\_collector.py

│   ├── build\_behavior\_features.py

│   ├── generate\_dataset.py

│   └── generate\_behavior\_dataset.py

│

├── ml/

│   ├── canary\_model.pkl

│   ├── canary\_decoy\_classifier.pkl

│   ├── behavior\_model.pkl

│   ├── train\_model.py

│   └── train\_behavior\_model.py

│

├── test\_files/

│   └── Dummy files used for testing

│

├── api.py

├── database.py

├── dashboard.py

├── monitor.py

├── check\_database.py

└── .gitignore

```



## ⚙️ Installation and Setup



### 1. Clone the repository



```bash

git clone https://github.com/2024a1r007/CANARY.git

cd CANARY

```



### 2. Create a virtual environment



```bash

python -m venv venv

```



Activate it on Windows PowerShell:



```powershell

.\\venv\\Scripts\\Activate.ps1

```



### 3. Install dependencies



```bash

pip install fastapi uvicorn streamlit watchdog pandas numpy scikit-learn joblib requests

```



### 4. Initialize the database



```bash

python database.py

```



### 5. Start the FastAPI backend



Open a separate terminal:



```bash

uvicorn api:app --reload

```



API documentation:



`http://127.0.0.1:8000/docs`



### 6. Start the monitoring system



Open another terminal:



```bash

python monitor.py

```



The monitoring system will load the trained ML models and begin watching the configured test folder.



### 7. Start the dashboard



Open another terminal:



```bash

streamlit run dashboard.py

```



The dashboard will open in your browser.



## 🧪 Testing



CANARY can be tested using dummy files inside the `test\_files` directory.



Suggested test scenarios:



1\. \*\*Normal activity:\*\* Create and modify a few dummy files with time intervals.

2\. \*\*Rapid activity:\*\* Create or modify multiple dummy files in a short period.

3\. \*\*Decoy interaction:\*\* Modify the designated decoy file.

4\. \*\*Behavioural anomaly:\*\* Generate unusual file-activity patterns without interacting with the decoy.



Observe the console output, Windows alerts, database records, and dashboard results.



## 📊 Machine Learning Evaluation



The following are preliminary evaluation results from synthetic datasets and held-out test samples.



| Model | Accuracy | Precision | Recall | F1-score |

|---|---:|---:|---:|---:|

| Isolation Forest | 69% | 81.3% | 50% | 0.619 |

| Decoy-Aware Random Forest | 92% | 83% | 78% | 0.804 |

| Behavioural Random Forest | 92.8% | 97.06% | 66% | 0.786 |



\*\*Important:\*\* These results are based on synthetic datasets. They do not establish real-world detection accuracy. Further testing with representative real-world activity data is required.



## ⚠️ Limitations



\- CANARY is an academic prototype, not production-grade endpoint security software.

\- The behavioural model currently uses synthetic training data.

\- File-system monitoring focuses on creation, modification, deletion, and rename/move events; it does not monitor every file-read operation.

\- It does not independently detect network-based data exfiltration.

\- Alerts notify the user but do not automatically block activity, lock folders, or restore modified files.

\- Real-world performance requires further validation and testing.



## 🚀 Future Scope



\- Train and evaluate models using representative real-world activity data.

\- Improve behavioural profiling and reduce false positives.

\- Extend monitoring to additional operating-system events.

\- Investigate network activity monitoring as a separate detection capability.

\- Improve detection speed and overall system performance.



## 🎓 Project Information



\*\*Project:\*\* CANARY – Behaviour-Based Ransomware Early-Warning System



\*\*Type:\*\* Academic Cybersecurity Project



\*\*Repository:\*\* https://github.com/2024a1r007/CANARY



\*\*Disclaimer:\*\* CANARY is developed for academic learning and controlled testing using dummy files. It should not be treated as a replacement for established endpoint protection or backup solutions.


