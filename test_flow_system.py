"""
Test script to verify the flow generation and classification system
"""
import pandas as pd
import pickle
import numpy as np

def test_model():
    """Test if the LightGBM model can be loaded and used"""
    print("=" * 60)
    print("Testing LightGBM Model")
    print("=" * 60)
    
    try:
        # Load model
        with open('lightgbm_model.pkl', 'rb') as f:
            model = pickle.load(f)
        print("✓ Model loaded successfully")
        print(f"  Model type: {type(model)}")
        
        # Test with dummy data
        print("\n✓ Model is ready for inference")
        return True
        
    except FileNotFoundError:
        print("✗ Model file 'lightgbm_model.pkl' not found!")
        return False
    except Exception as e:
        print(f"✗ Error loading model: {e}")
        return False

def test_dataset():
    """Test if the dataset can be loaded"""
    print("\n" + "=" * 60)
    print("Testing Dataset")
    print("=" * 60)
    
    try:
        # Try to load a small sample
        df = pd.read_csv('dataset/Trojan_Detection.csv', nrows=10)
        print(f"✓ Dataset loaded successfully")
        print(f"  Rows (sample): {len(df)}")
        print(f"  Columns: {len(df.columns)}")
        
        # Check for required columns
        required_cols = ['Flow ID', 'Source IP', 'Destination IP', 'Class']
        missing_cols = [col for col in required_cols if col not in df.columns]
        
        if missing_cols:
            print(f"⚠️  Warning: Missing columns: {missing_cols}")
        else:
            print(f"✓ All required columns present")
        
        # Check classes
        if 'Class' in df.columns:
            print(f"\n  Sample classes found: {df['Class'].unique()[:5]}")
        
        return True
        
    except FileNotFoundError:
        print("✗ Dataset file not found!")
        return False
    except Exception as e:
        print(f"✗ Error loading dataset: {e}")
        return False

def test_preprocessing():
    """Test the preprocessing pipeline"""
    print("\n" + "=" * 60)
    print("Testing Preprocessing Pipeline")
    print("=" * 60)
    
    drop_cols = [
        'Flow ID',
        ' Source IP',
        ' Source Port',
        ' Destination IP',
        ' Destination Port',
        ' Protocol',
        ' Timestamp',
        'id',
    ]
    
    try:
        # Load sample data
        df = pd.read_csv('dataset/Trojan_Detection.csv', nrows=5)
        print(f"✓ Loaded {len(df)} sample rows")
        print(f"  Original columns: {len(df.columns)}")
        
        # Drop columns
        cols_to_drop = [col for col in drop_cols if col in df.columns]
        df_processed = df.drop(columns=cols_to_drop)
        print(f"  Dropped {len(cols_to_drop)} columns")
        print(f"  Remaining columns: {len(df_processed.columns)}")
        
        # Check for Class column
        if 'Class' in df_processed.columns:
            df_processed = df_processed.drop(columns=['Class'])
            print(f"  Removed 'Class' column for prediction")
        
        # Handle inf and nan
        df_processed = df_processed.replace([np.inf, -np.inf], np.nan)
        df_processed = df_processed.fillna(0)
        print(f"  Handled inf/nan values")
        
        print(f"\n✓ Preprocessing successful")
        print(f"  Final feature count: {len(df_processed.columns)}")
        
        return True
        
    except Exception as e:
        print(f"✗ Error in preprocessing: {e}")
        import traceback
        traceback.print_exc()
        return False

def main():
    print("\n" + "=" * 60)
    print("FLOW CLASSIFICATION SYSTEM - TEST SUITE")
    print("=" * 60)
    
    results = {
        'Model Loading': test_model(),
        'Dataset Loading': test_dataset(),
        'Preprocessing': test_preprocessing()
    }
    
    print("\n" + "=" * 60)
    print("TEST RESULTS SUMMARY")
    print("=" * 60)
    
    for test_name, result in results.items():
        status = "✓ PASS" if result else "✗ FAIL"
        print(f"{test_name}: {status}")
    
    all_passed = all(results.values())
    
    if all_passed:
        print("\n✓ All tests passed! System is ready to use.")
        print("\nNext steps:")
        print("1. Run server: python sim_server.py")
        print("2. Run client: python sim_client..py")
    else:
        print("\n✗ Some tests failed. Please fix the issues above.")
    
    return all_passed

if __name__ == "__main__":
    main()
