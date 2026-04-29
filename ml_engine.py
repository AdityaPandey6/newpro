import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder
import joblib

class MLEngine:

    def __init__(self):
        self.model = RandomForestClassifier(n_estimators=100)
        self.protocol_encoder = LabelEncoder()
        self.flag_encoder = LabelEncoder()

    def preprocess(self, df):

        df["protocol"] = self.protocol_encoder.fit_transform(df["protocol"])
        df["flag"] = self.flag_encoder.fit_transform(df["flag"])

        X = df[
            ["packet_size",
             "flow_duration",
             "packet_rate",
             "payload_size",
             "protocol",
             "flag"]
        ]

        y = df["label"]

        return X, y

    def train_and_save(self, dataset_path):

        df = pd.read_csv(dataset_path)

        X, y = self.preprocess(df)

        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.2
        )

        self.model.fit(X_train, y_train)

        accuracy = self.model.score(X_test, y_test)

        print("Model Training Completed")
        print("Accuracy:", accuracy)

        joblib.dump(self.model, "rf_model.pkl")
        joblib.dump(self.protocol_encoder, "protocol_encoder.pkl")
        joblib.dump(self.flag_encoder, "flag_encoder.pkl")

        print("Model Saved Successfully")

    def load_model(self):

        self.model = joblib.load("rf_model.pkl")
        self.protocol_encoder = joblib.load("protocol_encoder.pkl")
        self.flag_encoder = joblib.load("flag_encoder.pkl")

        print("Trained Model Loaded")

    def predict(self, record):

        protocol_encoded = self.protocol_encoder.transform([record[4]])[0]
        flag_encoded = self.flag_encoder.transform([record[5]])[0]

        input_data = pd.DataFrame([[
            record[0],
            record[1],
            record[2],
            record[3],
            protocol_encoded,
            flag_encoded
        ]], columns=[
            "packet_size",
            "flow_duration",
            "packet_rate",
            "payload_size",
            "protocol",
            "flag"
        ])

        prediction = self.model.predict(input_data)

        return prediction[0]
