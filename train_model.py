from ml_engine import MLEngine

DATASET_PATH = "data/final_cleaned.csv"   # Later replace with custom_dataset.csv

print("\n===== TRAINING MODE STARTED =====\n")

ml_engine = MLEngine()

ml_engine.train_and_save(DATASET_PATH)

print("\n===== TRAINING MODE COMPLETED =====\n")
