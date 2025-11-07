import socket
import json
import pandas as pd
from datetime import datetime
import os
import pickle
import numpy as np

class FlowReceiver:
    def __init__(self, host='localhost', port=5555, model_path='lightgbm_model.pkl', 
                 iso_forest_path='models/IsolationForest/isolation_forest_model.joblib'):
        self.host = host
        self.port = port
        self.received_flows = []
        self.model = None
        self.iso_forest_model = None
        self.model_path = model_path
        self.iso_forest_path = iso_forest_path
        self.load_model()
        self.load_isolation_forest()
        
        # Columns to drop for preprocessing (handle both with and without leading spaces)
        self.drop_cols = [
            'Flow ID',
            'Source IP', ' Source IP',
            'Source Port', ' Source Port',
            'Destination IP', ' Destination IP',
            'Destination Port', ' Destination Port',
            'Protocol', ' Protocol',
            'Timestamp', ' Timestamp',
            'id',
        ]
    
    def load_model(self):
        """Load the LightGBM model"""
        try:
            with open(self.model_path, 'rb') as f:
                self.model = pickle.load(f)
            print(f"[SERVER] LightGBM model loaded successfully from {self.model_path}")
        except FileNotFoundError:
            print(f"[SERVER] WARNING: Model file {self.model_path} not found!")
            print(f"[SERVER] Server will run without LightGBM classification capability")
        except Exception as e:
            print(f"[SERVER] Error loading LightGBM model: {e}")
    
    def load_isolation_forest(self):
        """Load the Isolation Forest model"""
        try:
            import joblib
            self.iso_forest_model = joblib.load(self.iso_forest_path)
            print(f"[SERVER] Isolation Forest model loaded successfully from {self.iso_forest_path}")
        except FileNotFoundError:
            print(f"[SERVER] WARNING: Isolation Forest model file {self.iso_forest_path} not found!")
            print(f"[SERVER] Server will run without Isolation Forest classification capability")
        except Exception as e:
            print(f"[SERVER] Error loading Isolation Forest model: {e}")
    
    def preprocess_flow_data(self, df):
        """Preprocess flow data for model prediction"""
        # Create a copy to avoid modifying original
        processed_df = df.copy()
        
        # Drop non-feature columns (if they exist)
        cols_to_drop = [col for col in self.drop_cols if col in processed_df.columns]
        if cols_to_drop:
            processed_df = processed_df.drop(columns=cols_to_drop)
        
        # Remove 'Class' column if present (for prediction) - IMPORTANT!
        if 'Class' in processed_df.columns:
            processed_df = processed_df.drop(columns=['Class'])
        if 'Label' in processed_df.columns:
            processed_df = processed_df.drop(columns=['Label'])
        
        # Handle any infinite or NaN values
        processed_df = processed_df.replace([np.inf, -np.inf], np.nan)
        processed_df = processed_df.fillna(0)
        
        print(f"[SERVER] Preprocessed features: {len(processed_df.columns)} columns")
        
        return processed_df
    
    def classify_flows(self, flow_data):
        """Classify flows using both LightGBM and Isolation Forest models"""
        if self.model is None and self.iso_forest_model is None:
            print("[SERVER] No models loaded, skipping classification")
            return flow_data
        
        try:
            # Convert to DataFrame
            df = pd.DataFrame(flow_data)
            print(f"[SERVER] Original data: {len(df.columns)} columns")
            
            # Store original data for results
            original_df = df.copy()
            
            # Preprocess
            processed_df = self.preprocess_flow_data(df)
            
            print(f"[SERVER] After preprocessing: {len(processed_df.columns)} columns")
            
            # Initialize prediction columns
            original_df['LightGBM_Class'] = -1
            original_df['LightGBM_Label'] = 'Not Classified'
            original_df['IsolationForest_Class'] = -1
            original_df['IsolationForest_Label'] = 'Not Classified'
            
            # LightGBM predictions
            if self.model is not None:
                predictions_raw = self.model.predict(processed_df)
                print(f"[SERVER] LightGBM raw predictions (probabilities): {predictions_raw[:5]}")
                
                # Convert probabilities to binary (threshold at 0.5)
                lgb_predictions = (predictions_raw >= 0.5).astype(int)
                print(f"[SERVER] LightGBM binary predictions: {lgb_predictions[:5]}")
                
                original_df['LightGBM_Class'] = lgb_predictions
                original_df['LightGBM_Label'] = original_df['LightGBM_Class'].apply(
                    lambda x: 'Benign' if x == 0 else 'Trojan'
                )
                
                lgb_benign = int(sum(lgb_predictions == 0))
                lgb_trojan = int(sum(lgb_predictions == 1))
                print(f"[SERVER] LightGBM Results: Benign={lgb_benign}, Trojan={lgb_trojan}")
            
            # Isolation Forest predictions
            if self.iso_forest_model is not None:
                iso_predictions_raw = self.iso_forest_model.predict(processed_df)
                print(f"[SERVER] Isolation Forest raw predictions: {iso_predictions_raw[:5]}")
                
                # Convert Isolation Forest predictions: -1 (anomaly/trojan) -> 1, 1 (normal/benign) -> 0
                iso_predictions = np.where(iso_predictions_raw == -1, 1, 0)
                print(f"[SERVER] Isolation Forest binary predictions: {iso_predictions[:5]}")
                
                original_df['IsolationForest_Class'] = iso_predictions
                original_df['IsolationForest_Label'] = original_df['IsolationForest_Class'].apply(
                    lambda x: 'Benign' if x == 0 else 'Trojan'
                )
                
                iso_benign = int(sum(iso_predictions == 0))
                iso_trojan = int(sum(iso_predictions == 1))
                print(f"[SERVER] Isolation Forest Results: Benign={iso_benign}, Trojan={iso_trojan}")
            
            # Use primary prediction (combine both if available, or use whichever is available)
            if self.model is not None and self.iso_forest_model is not None:
                # Ensemble: Flag as trojan if either model detects it
                combined_predictions = np.maximum(
                    original_df['LightGBM_Class'].values,
                    original_df['IsolationForest_Class'].values
                )
                original_df['Predicted_Class'] = combined_predictions
                original_df['Predicted_Label'] = original_df['Predicted_Class'].apply(
                    lambda x: 'Benign' if x == 0 else 'Trojan'
                )
                print("[SERVER] Using ensemble prediction (OR logic)")
            elif self.model is not None:
                original_df['Predicted_Class'] = original_df['LightGBM_Class']
                original_df['Predicted_Label'] = original_df['LightGBM_Label']
                print("[SERVER] Using LightGBM prediction only")
            elif self.iso_forest_model is not None:
                original_df['Predicted_Class'] = original_df['IsolationForest_Class']
                original_df['Predicted_Label'] = original_df['IsolationForest_Label']
                print("[SERVER] Using Isolation Forest prediction only")
            
            # Statistics
            benign_count = int(sum(original_df['Predicted_Class'] == 0))
            trojan_count = int(sum(original_df['Predicted_Class'] == 1))
            total_count = len(original_df)
            
            print(f"[SERVER] Combined Classification Results:")
            print(f"[SERVER]   - Benign: {benign_count} ({benign_count/total_count*100:.1f}%)")
            print(f"[SERVER]   - Trojan: {trojan_count} ({trojan_count/total_count*100:.1f}%)")
            
            # Flag suspicious flows
            if trojan_count > 0:
                print(f"[SERVER] ⚠️  WARNING: {trojan_count} TROJAN flows detected!")
                trojan_flows = original_df[original_df['Predicted_Class'] == 1]
                for idx, flow in trojan_flows.head(5).iterrows():  # Show first 5
                    flow_id = flow.get('Flow ID', 'Unknown')
                    src_ip = flow.get('Source IP', 'Unknown')
                    dst_ip = flow.get('Destination IP', 'Unknown')
                    lgb_label = flow.get('LightGBM_Label', 'N/A')
                    iso_label = flow.get('IsolationForest_Label', 'N/A')
                    print(f"[SERVER]    🚨 Trojan Flow: {flow_id} ({src_ip} → {dst_ip})")
                    print(f"[SERVER]       LightGBM: {lgb_label}, IsoForest: {iso_label}")
                if len(trojan_flows) > 5:
                    print(f"[SERVER]    ... and {len(trojan_flows) - 5} more")
            else:
                print(f"[SERVER] ✓ All flows classified as BENIGN")
            
            return original_df.to_dict('records')
            
        except Exception as e:
            print(f"[SERVER] Error during classification: {e}")
            import traceback
            traceback.print_exc()
            return flow_data
        
    def start_server(self):
        """Start the server to receive flow data"""
        server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server_socket.bind((self.host, self.port))
        server_socket.listen(5)
        
        print(f"[SERVER] Listening on {self.host}:{self.port}")
        print("[SERVER] Waiting for connections...")
        
        try:
            while True:
                client_socket, address = server_socket.accept()
                print(f"\n[SERVER] Connection from {address}")
                self.handle_client(client_socket, address)
                
        except KeyboardInterrupt:
            print("\n[SERVER] Shutting down...")
        finally:
            server_socket.close()
            self.save_received_data()
            
    def handle_client(self, client_socket, address):
        """Handle incoming client connection and receive flow data"""
        try:
            # Receive data in chunks
            data_chunks = []
            while True:
                chunk = client_socket.recv(4096)
                if not chunk:
                    break
                data_chunks.append(chunk)
            
            # Combine all chunks
            full_data = b''.join(data_chunks)
            
            if full_data:
                # Decode and parse JSON data
                flow_data = json.loads(full_data.decode('utf-8'))
                
                print(f"[SERVER] Received {len(flow_data)} flow records")
                
                # Classify flows using LightGBM model
                classified_flows = self.classify_flows(flow_data)
                
                # Store classified flows
                self.received_flows.extend(classified_flows)
                
                # Display sample
                if classified_flows:
                    sample = classified_flows[0]
                    flow_id = sample.get('Flow ID', 'N/A')
                    predicted = sample.get('Predicted_Label', 'Not Classified')
                    print(f"[SERVER] Sample flow - ID: {flow_id}, Prediction: {predicted}")
                    print(f"[SERVER] Total flows received so far: {len(self.received_flows)}")
                
                # Prepare acknowledgment with classification results
                trojan_count = sum(1 for f in classified_flows if f.get('Predicted_Class') == 1)
                benign_count = sum(1 for f in classified_flows if f.get('Predicted_Class') == 0)
                
                # Get individual model counts
                lgb_trojan = sum(1 for f in classified_flows if f.get('LightGBM_Class') == 1)
                lgb_benign = sum(1 for f in classified_flows if f.get('LightGBM_Class') == 0)
                iso_trojan = sum(1 for f in classified_flows if f.get('IsolationForest_Class') == 1)
                iso_benign = sum(1 for f in classified_flows if f.get('IsolationForest_Class') == 0)
                
                ack_message = json.dumps({
                    'status': 'success',
                    'received_count': len(flow_data),
                    'total_count': len(self.received_flows),
                    'classification': {
                        'combined': {
                            'benign': benign_count,
                            'trojan': trojan_count,
                            'total': len(classified_flows)
                        },
                        'lightgbm': {
                            'benign': lgb_benign,
                            'trojan': lgb_trojan,
                            'total': lgb_benign + lgb_trojan
                        },
                        'isolation_forest': {
                            'benign': iso_benign,
                            'trojan': iso_trojan,
                            'total': iso_benign + iso_trojan
                        }
                    }
                }).encode('utf-8')
                client_socket.send(ack_message)
                
        except json.JSONDecodeError as e:
            print(f"[SERVER] Error decoding JSON: {e}")
        except Exception as e:
            print(f"[SERVER] Error handling client: {e}")
        finally:
            client_socket.close()
            
    def save_received_data(self):
        """Save received flow data to CSV"""
        if self.received_flows:
            df = pd.DataFrame(self.received_flows)
            output_file = f"received_flows_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
            df.to_csv(output_file, index=False)
            print(f"\n[SERVER] Saved {len(self.received_flows)} flows to {output_file}")
            print(f"[SERVER] Columns: {list(df.columns)[:10]}...")
        else:
            print("\n[SERVER] No data received to save")

if __name__ == "__main__":
    server = FlowReceiver(host='localhost', port=5555)
    server.start_server()
