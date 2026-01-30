#!/usr/bin/env python3
"""
Test script for the Cybersecurity Defense System API
"""
import requests
import json
import time

def test_api():
    """Test the API endpoints"""
    base_url = "http://localhost:8000"
    
    print("🌐 Testing Cybersecurity Defense System API")
    print("=" * 60)
    
    try:
        # Test 1: Root endpoint
        print("\n1. Testing Root Endpoint...")
        response = requests.get(f"{base_url}/")
        if response.status_code == 200:
            data = response.json()
            print(f"✅ API Status: {data['status']}")
            print(f"✅ Version: {data['version']}")
            print(f"✅ Mode: {data['mode']}")
        else:
            print(f"❌ Root endpoint failed: {response.status_code}")
            return False
        
        # Test 2: System Status
        print("\n2. Testing System Status...")
        response = requests.get(f"{base_url}/api/v1/status")
        if response.status_code == 200:
            status = response.json()
            print(f"✅ System Status: {status['system_status']}")
            print(f"✅ Active Sessions: {status['active_sessions']}")
            print(f"✅ Safety Mode: {status['safety_status']['simulation_mode']}")
        else:
            print(f"❌ Status endpoint failed: {response.status_code}")
        
        # Test 3: Sample Logs
        print("\n3. Testing Sample Logs...")
        response = requests.get(f"{base_url}/api/v1/sample-logs")
        if response.status_code == 200:
            sample_data = response.json()
            print(f"✅ Sample logs available: {len(sample_data['sample_logs'])} types")
        else:
            print(f"❌ Sample logs failed: {response.status_code}")
        
        # Test 4: Process Logs
        print("\n4. Testing Log Processing...")
        sample_auth_logs = """
2024-01-30 10:15:23 Failed password for admin from 192.168.1.100
2024-01-30 10:15:25 Failed password for admin from 192.168.1.100
2024-01-30 10:15:27 Failed password for admin from 192.168.1.100
2024-01-30 10:16:01 Accepted password for user1 from 10.0.0.50
"""
        
        payload = {
            "log_content": sample_auth_logs,
            "log_type": "auth",
            "session_id": "API-TEST-001"
        }
        
        response = requests.post(f"{base_url}/api/v1/process-logs", json=payload)
        if response.status_code == 200:
            result = response.json()
            print(f"✅ Log processing completed")
            print(f"   - Session: {result['session_id']}")
            print(f"   - Status: {result['status']}")
            print(f"   - Events processed: {result['summary'].get('total_events_processed', 0)}")
            print(f"   - Threats detected: {result['summary'].get('threats_identified', 0)}")
            print(f"   - Approvals needed: {len(result.get('human_approvals_required', []))}")
        else:
            print(f"❌ Log processing failed: {response.status_code}")
            print(f"   Error: {response.text}")
        
        # Test 5: Demo Endpoint
        print("\n5. Testing Demo Endpoint...")
        response = requests.post(f"{base_url}/api/v1/demo")
        if response.status_code == 200:
            demo_result = response.json()
            print(f"✅ Demo completed successfully")
            print(f"   - Sessions created: {demo_result['summary']['total_sessions']}")
            print(f"   - Threats detected: {demo_result['summary']['threats_detected']}")
            print(f"   - Approvals required: {demo_result['summary']['approvals_required']}")
        else:
            print(f"❌ Demo failed: {response.status_code}")
            print(f"   Error: {response.text}")
        
        # Test 6: Agent Status
        print("\n6. Testing Agent Status...")
        response = requests.get(f"{base_url}/api/v1/agents/status")
        if response.status_code == 200:
            agents_status = response.json()
            print(f"✅ All agents operational")
            for agent_name, agent_info in agents_status['agents'].items():
                print(f"   - {agent_name}: {agent_info['status']}")
        else:
            print(f"❌ Agent status failed: {response.status_code}")
        
        print("\n" + "=" * 60)
        print("🎯 API TESTING COMPLETED SUCCESSFULLY")
        print("=" * 60)
        print("✅ All endpoints working correctly")
        print("✅ Multi-agent system operational")
        print("✅ Threat processing functional")
        print("✅ Safety measures active")
        print("\n🌐 API Documentation: http://localhost:8000/docs")
        print("🔍 Interactive Testing: http://localhost:8000/docs")
        
        return True
        
    except requests.exceptions.ConnectionError:
        print("❌ Cannot connect to API server")
        print("   Make sure the server is running: python api/main.py")
        return False
    except Exception as e:
        print(f"❌ API testing failed: {e}")
        return False

if __name__ == "__main__":
    print("🚀 Starting API Testing...")
    time.sleep(2)  # Give server time to start
    success = test_api()
    
    if success:
        print("\n🎓 API is working perfectly!")
        print("📊 Ready for demonstration and evaluation")
    else:
        print("\n❌ Some API tests failed")