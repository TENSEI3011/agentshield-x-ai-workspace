"""Behavioural anomaly detection (SRS 11.7, Objective 4).

    features.py   feature engineering on agent action sequences (shared online / offline)
    dataset.py    labelled security dataset from telemetry (action-level and run-level)
    models.py     Logistic Regression, Random Forest, Isolation Forest (scikit-learn or NumPy)
    train.py      train + evaluate on held-out runs; save the model used online
    detector.py   online scoring of each tool call inside the before_tool extension point
"""
