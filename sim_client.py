import socket
import json
import pandas as pd
import numpy as np
from datetime import datetime, timedelta
import random
import time

class FlowGenerator:
    def __init__(self, csv_path='dataset/Trojan_Detection.csv'):
        self.csv_path = csv_path
        self.benign_data = None
        self.trojan_data = None
        
    def load_data(self):
        """Load both benign and trojan class data from CSV"""
        print("[CLIENT] Loading dataset...")
        try:
            # Load data
            df = pd.read_csv(self.csv_path)
            df = df.rename(columns={'Unnamed: 0': 'id'})
            
            # Filter for benign and trojan classes
            if 'Class' in df.columns:
                self.benign_data = df[df['Class'] == 'Benign'].copy()
                self.trojan_data = df[df['Class'] == 'Trojan'].copy()
            elif 'Label' in df.columns:
                self.benign_data = df[df['Label'] == 'Benign'].copy()
                self.trojan_data = df[df['Label'] == 'Trojan'].copy()
            else:
                # If no class column found, use all data as benign
                print("[CLIENT] Warning: No 'Class' or 'Label' column found, using all data as benign")
                self.benign_data = df.copy()
                self.trojan_data = pd.DataFrame()
            
            print(f"[CLIENT] Loaded {len(self.benign_data)} benign samples")
            print(f"[CLIENT] Loaded {len(self.trojan_data)} trojan samples")
            print(f"[CLIENT] Features: {len(self.benign_data.columns)} columns")
            return True
            
        except FileNotFoundError:
            print(f"[CLIENT] Error: File {self.csv_path} not found")
            return False
        except Exception as e:
            print(f"[CLIENT] Error loading data: {e}")
            return False
    
    def generate_augmented_flows(self, num_flows=10, include_trojan=True):
        """Generate augmented flow data from both benign and trojan samples"""
        if self.benign_data is None or len(self.benign_data) == 0:
            print("[CLIENT] No benign data available")
            return []
        
        # Calculate how many of each type to generate
        if include_trojan and self.trojan_data is not None and len(self.trojan_data) > 0:
            num_benign = num_flows // 2
            num_trojan = num_flows - num_benign
            print(f"[CLIENT] Generating {num_benign} benign + {num_trojan} trojan flows (Total: {num_flows})...")
        else:
            num_benign = num_flows
            num_trojan = 0
            print(f"[CLIENT] Generating {num_flows} benign flows only...")
        
        augmented_flows = []
        
        # Generate benign flows
        for i in range(num_benign):
            base_sample = self.benign_data.sample(n=1).iloc[0].to_dict()
            augmented_flow = self._augment_flow(base_sample, flow_id=i+1, flow_class='Benign')
            augmented_flows.append(augmented_flow)
        
        # Generate trojan flows
        for i in range(num_trojan):
            base_sample = self.trojan_data.sample(n=1).iloc[0].to_dict()
            augmented_flow = self._augment_flow(base_sample, flow_id=num_benign+i+1, flow_class='Trojan')
            augmented_flows.append(augmented_flow)
        
        # Shuffle to mix benign and trojan flows
        random.shuffle(augmented_flows)
        
        print(f"[CLIENT] Generated {num_benign} benign + {num_trojan} trojan flows")
        return augmented_flows
    
    def _augment_flow(self, base_sample, flow_id, flow_class='Benign'):
        """Apply augmentation techniques to create variation"""
        augmented = base_sample.copy()
        
        # Generate new Flow ID
        timestamp = datetime.now()
        src_ip = self._generate_ip()
        dst_ip = self._generate_ip()
        src_port = random.randint(1024, 65535)
        dst_port = random.randint(1, 65535)
        protocol = random.choice([6, 17])  # TCP or UDP
        
        augmented['Flow ID'] = f"{src_ip}-{dst_ip}-{src_port}-{dst_port}-{protocol}"
        augmented['Source IP'] = src_ip
        augmented['Source Port'] = src_port
        augmented['Destination IP'] = dst_ip
        augmented['Destination Port'] = dst_port
        augmented['Protocol'] = protocol
        augmented['Timestamp'] = timestamp.strftime('%Y-%m-%d %H:%M:%S.%f')
        
        # Apply slight variations to numerical features (±10%)
        numerical_features = [
            'Flow Duration', 'Total Fwd Packets', 'Total Backward Packets',
            'Total Length of Fwd Packets', 'Total Length of Bwd Packets',
            'Fwd Packet Length Max', 'Fwd Packet Length Min', 'Fwd Packet Length Mean',
            'Fwd Packet Length Std', 'Bwd Packet Length Max', 'Bwd Packet Length Min',
            'Bwd Packet Length Mean', 'Bwd Packet Length Std', 'Flow Bytes/s',
            'Flow Packets/s', 'Flow IAT Mean', 'Flow IAT Std', 'Flow IAT Max',
            'Flow IAT Min', 'Fwd IAT Total', 'Fwd IAT Mean', 'Fwd IAT Std',
            'Fwd IAT Max', 'Fwd IAT Min', 'Bwd IAT Total', 'Bwd IAT Mean',
            'Bwd IAT Std', 'Bwd IAT Max', 'Bwd IAT Min', 'Fwd Header Length',
            'Bwd Header Length', 'Fwd Packets/s', 'Bwd Packets/s',
            'Min Packet Length', 'Max Packet Length', 'Packet Length Mean',
            'Packet Length Std', 'Packet Length Variance', 'Average Packet Size',
            'Avg Fwd Segment Size', 'Avg Bwd Segment Size'
        ]
        
        for feature in numerical_features:
            if feature in augmented and pd.notna(augmented[feature]):
                original_value = float(augmented[feature])
                # Add Gaussian noise (±10%)
                noise_factor = np.random.normal(1.0, 0.1)
                augmented[feature] = max(0, original_value * noise_factor)
        
        # Keep flag counts as integers
        flag_features = [
            'FIN Flag Count', 'SYN Flag Count', 'RST Flag Count',
            'PSH Flag Count', 'ACK Flag Count', 'URG Flag Count',
            'CWE Flag Count', 'ECE Flag Count', 'Fwd PSH Flags',
            'Bwd PSH Flags', 'Fwd URG Flags', 'Bwd URG Flags'
        ]
        
        for feature in flag_features:
            if feature in augmented and pd.notna(augmented[feature]):
                augmented[feature] = int(augmented[feature])
        
        # Set the class label
        if 'Class' in augmented:
            augmented['Class'] = flow_class
        
        return augmented
    
    def _generate_ip(self):
        """Generate a random IP address"""
        return f"{random.randint(1, 255)}.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}"
    
    def send_flows(self, flows, host='localhost', port=5555):
        """Send generated flows to server via socket"""
        if not flows:
            print("[CLIENT] No flows to send")
            return False
        
        try:
            # Create socket connection
            client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            print(f"[CLIENT] Connecting to {host}:{port}...")
            client_socket.connect((host, port))
            print(f"[CLIENT] Connected successfully")
            
            # Convert flows to JSON and send
            json_data = json.dumps(flows, default=str)
            client_socket.sendall(json_data.encode('utf-8'))
            print(f"[CLIENT] Sent {len(flows)} flow records")
            
            # Shutdown write side to signal end of data
            client_socket.shutdown(socket.SHUT_WR)
            
            # Wait for acknowledgment
            ack_data = client_socket.recv(4096)
            if ack_data:
                ack = json.loads(ack_data.decode('utf-8'))
                print(f"[CLIENT] Server acknowledgment: {ack}")
                
                # Display classification results if available
                if 'classification' in ack:
                    classification = ack['classification']
                    
                    print(f"\n[CLIENT] 📊 Classification Results from Server:")
                    
                    # Combined results
                    if 'combined' in classification:
                        combined = classification['combined']
                        print(f"\n[CLIENT] 🔗 Combined Model (Ensemble):")
                        print(f"[CLIENT]   ✓ Benign: {combined.get('benign', 0)}")
                        print(f"[CLIENT]   ⚠️  Trojan: {combined.get('trojan', 0)}")
                        print(f"[CLIENT]   Total: {combined.get('total', 0)}")
                    
                    # LightGBM results
                    if 'lightgbm' in classification:
                        lgb = classification['lightgbm']
                        print(f"\n[CLIENT] 🌳 LightGBM Model:")
                        print(f"[CLIENT]   ✓ Benign: {lgb.get('benign', 0)}")
                        print(f"[CLIENT]   ⚠️  Trojan: {lgb.get('trojan', 0)}")
                        print(f"[CLIENT]   Total: {lgb.get('total', 0)}")
                    
                    # Isolation Forest results
                    if 'isolation_forest' in classification:
                        iso = classification['isolation_forest']
                        print(f"\n[CLIENT] 🌲 Isolation Forest Model:")
                        print(f"[CLIENT]   ✓ Benign: {iso.get('benign', 0)}")
                        print(f"[CLIENT]   ⚠️  Trojan: {iso.get('trojan', 0)}")
                        print(f"[CLIENT]   Total: {iso.get('total', 0)}")
                    
                    # Calculate actual counts from sent data
                    actual_benign = sum(1 for f in flows if f.get('Class') == 'Benign')
                    actual_trojan = sum(1 for f in flows if f.get('Class') == 'Trojan')
                    
                    print(f"\n[CLIENT] 🎯 Ground Truth:")
                    print(f"[CLIENT]   Actual Benign: {actual_benign}")
                    print(f"[CLIENT]   Actual Trojan: {actual_trojan}")
                    
                    # Check for detections
                    combined_trojan = classification.get('combined', {}).get('trojan', 0)
                    lgb_trojan = classification.get('lightgbm', {}).get('trojan', 0)
                    iso_trojan = classification.get('isolation_forest', {}).get('trojan', 0)
                    
                    if combined_trojan > 0 or lgb_trojan > 0 or iso_trojan > 0:
                        print(f"\n[CLIENT] 🚨 ALERT: Trojan packets detected by models!")
                        if lgb_trojan > 0:
                            print(f"[CLIENT]   - LightGBM detected {lgb_trojan} trojan(s)")
                        if iso_trojan > 0:
                            print(f"[CLIENT]   - Isolation Forest detected {iso_trojan} trojan(s)")
                        if combined_trojan > 0:
                            print(f"[CLIENT]   - Combined: {combined_trojan} trojan(s) total")
                    
                    # Calculate accuracy for each model if we have ground truth
                    if actual_trojan > 0 or actual_benign > 0:
                        print(f"\n[CLIENT] 📈 Model Performance:")
                        
                        # Combined model accuracy
                        if 'combined' in classification:
                            combined = classification['combined']
                            detected_correctly = min(combined.get('trojan', 0), actual_trojan) + min(combined.get('benign', 0), actual_benign)
                            accuracy = (detected_correctly / len(flows)) * 100
                            print(f"[CLIENT]   Combined Model Accuracy: {accuracy:.2f}%")
                        
                        # LightGBM accuracy
                        if 'lightgbm' in classification:
                            lgb = classification['lightgbm']
                            if lgb.get('total', 0) > 0:
                                detected_correctly = min(lgb.get('trojan', 0), actual_trojan) + min(lgb.get('benign', 0), actual_benign)
                                accuracy = (detected_correctly / len(flows)) * 100
                                print(f"[CLIENT]   LightGBM Accuracy: {accuracy:.2f}%")
                        
                        # Isolation Forest accuracy
                        if 'isolation_forest' in classification:
                            iso = classification['isolation_forest']
                            if iso.get('total', 0) > 0:
                                detected_correctly = min(iso.get('trojan', 0), actual_trojan) + min(iso.get('benign', 0), actual_benign)
                                accuracy = (detected_correctly / len(flows)) * 100
                                print(f"[CLIENT]   Isolation Forest Accuracy: {accuracy:.2f}%")
            
            client_socket.close()
            return True
            
        except ConnectionRefusedError:
            print(f"[CLIENT] Error: Could not connect to {host}:{port}")
            print("[CLIENT] Make sure the server is running first")
            return False
        except Exception as e:
            print(f"[CLIENT] Error sending data: {e}")
            return False

def main():
    """Main client function"""
    generator = FlowGenerator()
    
    # Load both benign and trojan data
    if not generator.load_data():
        print("[CLIENT] Failed to load data. Exiting...")
        return
    
    # Check if trojan data is available
    has_trojan = generator.trojan_data is not None and len(generator.trojan_data) > 0
    
    # Generate augmented flows
    num_flows = int(input("\nEnter number of flows to generate (default 10): ") or "10")
    
    if has_trojan:
        include_trojan = input("Include trojan flows for testing? (y/n, default y): ").lower() or 'y'
        include_trojan = include_trojan == 'y'
    else:
        include_trojan = False
        print("[CLIENT] No trojan data available, generating benign flows only")
    
    flows = generator.generate_augmented_flows(num_flows=num_flows, include_trojan=include_trojan)
    
    if not flows:
        print("[CLIENT] Failed to generate flows")
        return
    
    # Display sample flow and statistics
    print("\n[CLIENT] Sample generated flow:")
    sample_keys = ['Flow ID', 'Source IP', 'Destination IP', 'Protocol', 
                   'Total Fwd Packets', 'Total Backward Packets', 'Class']
    for key in sample_keys:
        if key in flows[0]:
            print(f"  {key}: {flows[0][key]}")
    
    # Show class distribution
    benign_count = sum(1 for f in flows if f.get('Class') == 'Benign')
    trojan_count = sum(1 for f in flows if f.get('Class') == 'Trojan')
    print(f"\n[CLIENT] Generated flows breakdown:")
    print(f"  Benign: {benign_count}")
    print(f"  Trojan: {trojan_count}")
    
    # Ask user confirmation before sending
    send = input("\nSend flows to server? (y/n): ").lower()
    if send == 'y':
        generator.send_flows(flows)
    else:
        # Save locally
        df = pd.DataFrame(flows)
        filename = f"generated_flows_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
        df.to_csv(filename, index=False)
        print(f"\n[CLIENT] Saved flows to {filename}")

if __name__ == "__main__":
    main()
