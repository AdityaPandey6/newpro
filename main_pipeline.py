import pandas as pd
from signature_engine import SignatureEngine
from ml_engine import MLEngine

DATASET_PATH = "data/traffic.csv"

MAX_RECORDS = 500        
MAX_PRINT_ALERTS = 20   

print("\n========== IDS SYSTEM STARTED ==========\n")

alert_log = open("alerts_log.txt", "w")

signature_engine = SignatureEngine()
ml_engine = MLEngine()


df = pd.read_csv(DATASET_PATH)
df = df.head(MAX_RECORDS)

print("Dataset Loaded Successfully")
print("Traffic Records Used:", len(df))


print("\nTraining Anomaly Detection Model...\n")
ml_engine.train_and_save(DATASET_PATH)


alert_count = 0
signature_alerts = 0
ml_alerts = 0

attack_stats = {}

printed_alerts = 0

print("\nStarting Real-Time IDS Simulation...\n")

for index, row in df.iterrows():

    if index % 100 == 0:
        print("Processed", index, "records...")

    signature_result = signature_engine.detect(row)

    if signature_result != "NORMAL":

        msg = f"SIGNATURE ALERT: {signature_result} Source: {row['src_ip']}"

        if printed_alerts < MAX_PRINT_ALERTS:
            print(msg)
            printed_alerts += 1

        alert_log.write(msg + "\n")

        alert_count += 1
        signature_alerts += 1

        attack_stats[signature_result] = attack_stats.get(signature_result, 0) + 1

    else:

        record = [
            float(row["packet_size"]),
            float(row["flow_duration"]),
            float(row["packet_rate"]),
            float(row["payload_size"]),
            row["protocol"],
            row["flag"]
        ]

        ml_result = ml_engine.predict(record)

        if ml_result != "Normal":

            msg = f"ML ALERT: {ml_result} Source: {row['src_ip']}"

            if printed_alerts < MAX_PRINT_ALERTS:
                print(msg)
                printed_alerts += 1

            alert_log.write(msg + "\n")

            alert_count += 1
            ml_alerts += 1

            attack_stats[ml_result] = attack_stats.get(ml_result, 0) + 1


alert_log.close()

print("\n===================================")
print("IDS EXECUTION COMPLETED")
print("===================================")

print("Total Alerts Generated:", alert_count)
print("Signature Based Alerts:", signature_alerts)
print("ML Based Alerts:", ml_alerts)

print("\nAttack Distribution:")

for attack, count in attack_stats.items():
    print(attack, ":", count)

print("\nAlert log saved in: alerts_log.txt")
print("\n========== IDS SYSTEM STOPPED ==========\n")
