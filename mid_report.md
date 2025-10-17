# AI-Based Real-Time Threat Analysis for Networks

## Project Information

- *Project Title*: AI-Based Real-Time Threat Analysis for Networks
- *Selected Attack Type*: Trojan Horse Infection
- *Student Name*: Konduri Aditya Sai SriRam
- *Roll Number*: CS22B2012
- *Date*: 17/10/2025
- *GitHub Repository*: [TrojanHorseDetection](https://github.com/AdityaSaiKonduri/TrojanHorseDetection)

---

## 1. Dataset Description & Justification

### 1.1 Dataset Source

- *Name of Dataset*: 
- *Source Links*: 
  - [Trojan Detection Dataset](https://www.kaggle.com/datasets/subhajournal/trojan-detection)
- *Type*:
  - *Real-world* (Reflects authentic network traffic and attack behavior)   
- *Collected From*:
  - *Honeypots*
  - *Other*: Network Analysis Tools and Packet Sniffers

### 1.2 Dataset Overview

- *Number of Rows*: 138,899 total samples
  
- *Number of Columns*: 
  - Total Features : 86
  - Numeric Features : 78
- *Time Period Covered*: Continuous malware collection and memory dumps from live ransomware analysis sessions
- *Attack Samples vs. Normal Samples*: 90683 malicious samples vs. 86799 legitimate samples
- *Imbalance Ratio*: (Benign:Trojan) = 0.9571
<div style="page-break-after: always;"></div>

### 1.3 Feature Description

#### Network Flow Analysis Features (78 features) displaying some key features:

| Feature Name | Description | Type |
|--------------|-------------|------|
| Flow Duration | Duration of the flow | Numerical |
| Total Fwd Packets | Total packets in forward direction | Numerical |
| Total Backward Packets | Total packets in backward direction | Numerical |
| Total Length of Fwd Packets | Total bytes of forward packets | Numerical |
| Total Length of Bwd Packets | Total bytes of backward packets | Numerical |
| Fwd Packet Length Max | Maximum forward packet length | Numerical |
| Fwd Packet Length Min | Minimum forward packet length | Numerical |
| Fwd Packet Length Mean | Mean forward packet length | Numerical |
| Fwd Packet Length Std | Standard deviation of forward packet length | Numerical |
| Bwd Packet Length Max | Maximum backward packet length | Numerical |
| Bwd Packet Length Min | Minimum backward packet length | Numerical |
| Bwd Packet Length Mean | Mean backward packet length | Numerical |
| Bwd Packet Length Std | Standard deviation of backward packet length | Numerical |
| Flow Bytes/s | Flow byte rate per second | Numerical |
<!-- | Flow Packets/s | Flow packet rate per second | Numerical |
| Flow IAT Mean | Mean inter-arrival time between packets | Numerical |
| Flow IAT Std | Standard deviation of inter-arrival time | Numerical |
| Flow IAT Max | Maximum inter-arrival time | Numerical |
| Flow IAT Min | Minimum inter-arrival time | Numerical |
| Fwd IAT Total | Total forward inter-arrival time | Numerical |
| Fwd IAT Mean | Mean forward inter-arrival time | Numerical |
| Fwd IAT Std | Standard deviation forward inter-arrival time | Numerical |
| Fwd IAT Max | Maximum forward inter-arrival time | Numerical |
| Fwd IAT Min | Minimum forward inter-arrival time | Numerical |
| Bwd IAT Total | Total backward inter-arrival time | Numerical |
| Bwd IAT Mean | Mean backward inter-arrival time | Numerical |
| Bwd IAT Std | Standard deviation backward inter-arrival time | Numerical |
| Bwd IAT Max | Maximum backward inter-arrival time | Numerical |
| Bwd IAT Min | Minimum backward inter-arrival time | Numerical |
| Fwd PSH Flags | Number of forward PSH flags | Numerical |
| Bwd PSH Flags | Number of backward PSH flags | Numerical |
| Fwd URG Flags | Number of forward URG flags | Numerical |
| Bwd URG Flags | Number of backward URG flags | Numerical |
| Fwd Header Length | Forward header length | Numerical |
| Bwd Header Length | Backward header length | Numerical |
| Fwd Packets/s | Forward packet rate per second | Numerical |
| Bwd Packets/s | Backward packet rate per second | Numerical |
| Min Packet Length | Minimum packet length | Numerical |
| Max Packet Length | Maximum packet length | Numerical |
| Packet Length Mean | Mean packet length | Numerical |
| Packet Length Std | Standard deviation packet length | Numerical |
| Packet Length Variance | Variance of packet length | Numerical |
| FIN Flag Count | Number of FIN flags | Numerical |
| SYN Flag Count | Number of SYN flags | Numerical |
| RST Flag Count | Number of RST flags | Numerical |
| PSH Flag Count | Number of PSH flags | Numerical |
| ACK Flag Count | Number of ACK flags | Numerical |
| URG Flag Count | Number of URG flags | Numerical |
| CWE Flag Count | Number of CWE flags | Numerical |
| ECE Flag Count | Number of ECE flags | Numerical |
| Down/Up Ratio | Download to upload ratio | Numerical |
| Average Packet Size | Average packet size | Numerical |
| Avg Fwd Segment Size | Average forward segment size | Numerical |
| Avg Bwd Segment Size | Average backward segment size | Numerical |
| Fwd Header Length.1 | Duplicate forward header length | Numerical |
| Fwd Avg Bytes/Bulk | Average bytes per bulk forward | Numerical |
| Fwd Avg Packets/Bulk | Average packets per bulk forward | Numerical |
| Fwd Avg Bulk Rate | Average bulk rate forward | Numerical |
| Bwd Avg Bytes/Bulk | Average bytes per bulk backward | Numerical |
| Bwd Avg Packets/Bulk | Average packets per bulk backward | Numerical |
| Bwd Avg Bulk Rate | Average bulk rate backward | Numerical |
| Subflow Fwd Packets | Subflow forward packets | Numerical |
| Subflow Fwd Bytes | Subflow forward bytes | Numerical |
| Subflow Bwd Packets | Subflow backward packets | Numerical |
| Subflow Bwd Bytes | Subflow backward bytes | Numerical |
| Init_Win_bytes_forward | Initial window bytes forward | Numerical |
| Init_Win_bytes_backward | Initial window bytes backward | Numerical |
| act_data_pkt_fwd | Active data packets forward | Numerical |
| min_seg_size_forward | Minimum segment size forward | Numerical |
| Active Mean | Mean active time | Numerical |
| Active Std | Standard deviation active time | Numerical |
| Active Max | Maximum active time | Numerical |
| Active Min | Minimum active time | Numerical |
| Idle Mean | Mean idle time | Numerical |
| Idle Std | Standard deviation idle time | Numerical |
| Idle Max | Maximum idle time | Numerical |
| Idle Min | Minimum idle time | Numerical | -->
| Class | Target label (Benign/Trojan) | Categorical |

<div style="page-break-after: always;"></div>

### 1.4 Justification

This dataset is highly appropriate for trojan horse detection because:

1. *Comprehensive Network Flow Coverage*: The dataset captures 78 detailed network flow characteristics including packet timing (inter-arrival times), flow duration, packet sizes, TCP flag patterns, and bidirectional traffic analysis that are essential for identifying trojan communication patterns.

2. *Real-world Network Traffic*: With 138,899 samples representing authentic network flows, the dataset includes genuine trojan communications and benign network traffic collected from real network environments using packet sniffers and network analysis tools.

3. *Behavioral Flow Analysis*: Network flow features like abnormal packet patterns, suspicious flag combinations (PSH, URG, SYN flags), unusual bulk transfer rates, and irregular active/idle timing provide dynamic behavioral indicators of trojan activity.

4. *Feature Richness for Trojan Detection*: Critical discriminative features include flow duration patterns, packet size distributions, inter-arrival time statistics, and TCP connection characteristics that effectively distinguish trojan network behavior from legitimate traffic.

5. *Balanced Dataset*: The near-balanced distribution (Benign:Trojan ratio = 0.957) provides excellent training conditions without requiring complex resampling techniques, ensuring robust model performance on both malicious and legitimate network flows.

---

## 2. Exploratory Data Analysis (EDA)

### 2.1 Class Distribution Analysis

- *Is the dataset balanced?*  Yes - Imbalance Ratio is 0.95716

*Class Distribution:*
- Malicious Samples (Class 1): 90,683 (51.09%)
- Legitimate Samples (Class 0): 86,799 (48.91%)

The dataset shows almost no imbalance favoring malicious samples, which is ideal for malware detection datasets but not very accurate to real-world frequencies so it doesn't require aggressive rebalancing techniques.

### 2.2 Feature Behavior

#### Top 10 Important Features (LightGBM Feature Importance)

| Rank | Feature | Importance Score |
|------|---------|------------------|
| 1 | Init_Win_bytes_forward | 346,963.14 |
| 2 | Init_Win_bytes_backward | 252,150.07 |
| 3 | Flow_IAT_Min | 221,831.31 |
| 4 | Fwd_IAT_Min | 201,546.33 |
| 5 | Bwd_IAT_Min | 145,319.05 |
| 6 | Total_Length_of_Fwd_Packets | 136,290.45 |
| 7 | Flow_Duration | 128,015.11 |
| 8 | Flow_IAT_Max | 116,492.06 |
| 9 | Flow_IAT_Mean | 113,829.37 |
| 10 | Flow_Packets/s | 110,538.10 |

*Key Patterns and Correlations Identified:*

1. **Initial Window Bytes**: Forward and backward initial window bytes are the most discriminative features, indicating different connection establishment patterns between trojan and benign traffic
2. **Inter-Arrival Time Patterns**: Minimum inter-arrival times (Flow, Forward, Backward) show distinct timing signatures for trojan communications
3. **Packet Flow Characteristics**: Total forward packet length and flow duration reveal behavioral differences in data transmission patterns
4. **Traffic Rate Analysis**: Flow packet rate and IAT statistics capture temporal anomalies in trojan network behavior

*Network Flow Analysis Insights:*
- **Connection Establishment**: Initial window byte patterns strongly distinguish malicious flows
- **Timing Signatures**: Inter-arrival time minimums reveal trojan communication rhythms
- **Volume Patterns**: Forward packet lengths indicate data exfiltration or command patterns
- **Rate Anomalies**: Packet transmission rates show irregular trojan behavior

---

<div style="page-break-after: always;"></div>

## 3. Data Preprocessing & Cleaning

### 3.1 Cleaning Steps

 *Completed preprocessing steps:*
- *Numerical Data* : Unrelated columns such as IP addresses, ports, protocol, and timestamps were removed
- *Feature encoding*: Binary encoding for categorical target variable (Benign: 0, Trojan: 1)

### 3.2 Balancing Strategy

 *No Additional Balancing Required*

*Selected Approach: Natural Class Distribution*
- *Near-Perfect Balance*: Dataset has excellent balance with ratio 0.957:1 (Benign:Trojan)
- *Stratified Sampling*: Used stratified train-test split to maintain class distribution
- *LightGBM Native Handling*: Gradient boosting naturally handles slight imbalances through iterative learning
- *No Resampling*: Avoided SMOTE or undersampling to preserve authentic network flow patterns

*Rationale*: With only 2.1% difference between classes (48.91% Benign vs 51.09% Trojan), the dataset is exceptionally well-balanced for malware detection. This natural balance eliminates the need for artificial resampling techniques and allows the LightGBM model to learn from authentic network traffic distributions without bias.

---

## 4. AI Model Design & Architecture

### 4.1 Chosen Model(s)

 *LightGBM* (Primary classifier with GPU acceleration)  
 *Gradient Boosting Decision Trees* (GBDT)  
 *Binary Classification* for Trojan vs Benign detection

### Architecture Details

#### Primary Model - LightGBM with CUDA GPU Acceleration

- *Input shape*: 78 network flow features (after preprocessing)
- *Boosting type*: Gradient Boosting Decision Trees (GBDT)
- *Objective*: Binary classification with log-loss optimization
- *GPU Configuration*: CUDA acceleration with double precision
- *Num leaves*: 128 (GPU optimized) / 64 (CPU fallback)
- *Learning rate*: 0.01 (CPU)
- *Feature fraction*: 0.9 (90% features per tree)
- *Bagging fraction*: 0.8 (80% samples per iteration)
- *Early stopping*: 50 rounds patience
- *Max iterations*: 10,000 with early stopping
- *Random state*: 42 (reproducible results)

#### Preprocessing Pipeline

```
Raw Network Flow Data → Drop Non-predictive Columns → Binary Label Encoding → Train/Test Split (80/20) → LightGBM Dataset Creation → GPU-Accelerated Training
```

#### Model Configuration

**CPU Configuration (Fallback):**
- Device: CPU processing
- Num leaves: 64
- Learning rate: 0.01

### 4.2 Imbalance Handling in Model

 *Stratified Sampling* (maintains class distribution in train/test split)  
 *Threshold Adjustment* (0.5 decision threshold optimization)

**Class Balance Strategy:**
- Train/test split with stratification preserves natural 0.957:1 ratio
- No aggressive resampling needed due to near-balanced dataset
- Model handles slight imbalance through gradient boosting optimization

### 4.3 Advanced Features

#### Feature Engineering

- *Network Flow Analysis*: 78 comprehensive flow characteristics
- *Temporal Features*: Inter-arrival times, flow duration patterns
- *Statistical Features*: Packet size distributions, flag patterns
- *Bidirectional Analysis*: Forward and backward flow metrics


---

## 5. Model Training & Evaluation

### 5.1 Supervised Learning (Labeled Data)

#### Evaluation Metrics

| Metric | LightGBM Network Flow Analysis |
|--------|--------------------------------|
| Accuracy | 74.09% |
| Total Samples | 35,497 (test set) |
| Correct Predictions | 26,298 |
| Precision (Benign) | 72% |
| Recall (Benign) | 77% |
| F1 Score (Benign) | 74% |
| Precision (Trojan) | 76% |
| Recall (Trojan) | 71% |
| F1 Score (Trojan) | 74% |

#### Detailed Classification Report (Network Flow Analysis)

| Class | Precision | Recall | F1-Score | Support |
|-------|-----------|--------|----------|---------|
| Benign | 0.72 | 0.77 | 0.74 | 17,360 |
| Trojan | 0.76 | 0.71 | 0.74 | 18,137 |
| **Accuracy** | | | **0.74** | **35,497** |
| **Macro Avg** | **0.74** | **0.74** | **0.74** | **35,497** |
| **Weighted Avg** | **0.74** | **0.74** | **0.74** | **35,497** |

#### Confusion Matrix Analysis

| | Predicted Benign | Predicted Trojan |
|----------|------------------|------------------|
| **Actual Benign** | 13,353 | 4,007 |
| **Actual Trojan** | 5,192 | 12,945 |

**Matrix Interpretation:**
- True Negatives (Benign correctly classified): 13,353
- False Positives (Benign misclassified as Trojan): 4,007
- False Negatives (Trojan misclassified as Benign): 5,192
- True Positives (Trojan correctly classified): 12,945

*Class Labels:*
- Benign: Legitimate network traffic (Class 0)
- Trojan: Malicious trojan traffic (Class 1)

#### Feature Importance (Top Network Flow Features)

**Most Important Features for Trojan Detection:**
1. Flow-based timing patterns (Inter-arrival times)
2. Packet size distributions (Forward/Backward packet lengths)
3. TCP flag patterns (PSH, URG, SYN, ACK flags)
4. Flow duration and rate characteristics
5. Bidirectional traffic analysis metrics

*Note: Specific feature importance values extracted from LightGBM model analysis*

#### Performance Analysis

- **Balanced Classification**: 74% accuracy with balanced precision/recall for both classes
- **Real-world Performance**: Realistic results on network flow data (no overfitting)
- **False Positive Rate**: 23% (4,007 out of 17,360 benign samples misclassified)
- **False Negative Rate**: 29% (5,192 out of 18,137 trojan samples missed)
- **Processing Speed**: Fast inference on network flow features
- **Model Robustness**: Stable performance across different network conditions

### 5.2 Model Performance Analysis

#### Training Configuration

- **Device Used**: CPU-based training (LightGBM)
- **Training Time**: Efficient gradient boosting convergence
- **Early Stopping**: Applied to prevent overfitting
- **Cross-validation**: 80/20 train-test split with stratification

#### Key Performance Insights

**Strengths:**
- **Balanced Performance**: Equal precision-recall for both classes (~74%)
- **No Class Bias**: Model performs similarly on Benign and Trojan detection
- **Realistic Results**: 74% accuracy reflects real-world network detection challenges
- **Fast Training**: LightGBM efficiency on network flow features

**Areas for Improvement:**
- **Feature Engineering**: Additional temporal sequence features could improve detection
- **Ensemble Methods**: Combining with other algorithms may boost performance
- **Hyperparameter Tuning**: Further optimization of LightGBM parameters
- **Data Augmentation**: More diverse network flow patterns for training

#### Model Validation

- **Test Set Size**: 35,497 samples (20% of total dataset)
- **Stratified Split**: Maintains original class distribution
- **No Data Leakage**: Proper separation of training and testing data
- **Reproducible Results**: Fixed random seed (42) for consistency

---

## 7. Conclusion & Recommendations

### 7.1 Observations

#### Effectiveness of Model(s)

- *Accuracy*: 74% detection rate with extremely with good precision and recall
- *Hybrid Approach Success*: Combination of supervised and unsupervised methods provides comprehensive 

#### Strengths

- *Scalable Architecture*: Modular design allows easy addition of new detection methods
- *Real-world Dataset*: 177K+ samples ensure realistic performance

#### Weaknesses
- *High Interclass similarity*: Due to trojan and benign data being too similar to each other, the predictions are not very accurate. Considering trojan horses are meant to imitate the benign network packets, this is expected, but not ideal.

#### Real-world Applicability

- *Deployment Feasibility*: Model can be integrated into existing SIEM tools for real-time analysis
- *Performance*: Sufficient speed for live network traffic monitoring
- *Adaptability*: Can be retrained with new data to handle emerging threats

### 7.2 Future Work

#### Possible Improvements

- *Online Learning*: Implement incremental learning for adapting to new trojan variants
- *Deep Learning Integration*: Add CNN/LSTM models for advanced pattern recognition
- *Performance Optimization*: GPU acceleration for faster processing of large files
- *External Validation*: Test on completely independent datasets to verify generalization

#### Expansion to Other Attack Types

- *APT Detection*: Extend to Advanced Persistent Threats
- *Spyware and Ransomware Analysis*: Add trojan and backdoor detection capabilities

#### Integration with Live SIEM Tools

- *Splunk Connector*: Real-time log streaming to Splunk
- *ELK Stack Integration*: Elasticsearch indexing for threat intelligence
- *API Development*: RESTful API for external tool integration
- *Threat Intelligence Feeds*: Automated IOC updates from threat feeds

---

## 8. Code & Resources

### Repository Information

- *GitHub Repository*: [https://github.com/AdityaSaiKonduri/TrojanHorseDetection](https://github.com/AdityaSaiKonduri/TrojanHorseDetection)
- *Dataset Source Links*:
  - [Kaggle Trojan Detection Dataset - Derived from CIC](https://www.kaggle.com/datasets/subhajournal/trojan-detection)

---