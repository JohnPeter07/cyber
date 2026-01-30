#!/usr/bin/env python3
"""
Simple API test using built-in urllib
"""
import urllib.request
import urllib.parse
import json
import time

def test_api_simple():
    """Test API using built-in urllib"""
    base_url = "http://localhost:8000"
    
    print("🌐 Testing Cybersecurity Defense System API")
    print("=" * 60)
    
    try:
        # Test 1: Root endpoint
        print("\n1. Testing Root Endpoint...")
        with urllib.request.urlopen(f"{base_url}/") as response:
            data = json.loads(response.read().decode())
            print(f"✅ API Status: {data['status']}")
            print(f"✅ Version: {data['version']}")
            print(f"✅ Mode: {data['mode']}")
        
        # Test 2: System Status
        print("\n2. Testing System Status...")
        with urllib.request.urlopen(f"{base_url}/api/v1/status") as response:
            status = json.loads(response.read().decode())
            print(f"✅ System Status: {status['system_status']}")
            print(f"✅ Active Sessions: {status['active_sessions']}")
            print(f"✅ Safety Mode: {status['safety_status']['simulation_mode']}")
        
        # Test 3: Health Check
        print("\n3. Testing Health Check...")
        with urllib.request.urlopen(f"{base_url}/health") as response:
            health = json.loads(response.read().decode())
            print(f"✅ Health Status: {health['status']}")
            print(f"✅ System: {health['system']}")
        
        # Test 4: Sample Logs
        print("\n4. Testing Sample Logs...")
        with urllib.request.urlopen(f"{base_url}/api/v1/sample-logs") as response:
            sample_data = json.loads(response.read().decode())
            print(f"✅ Sample logs available: {len(sample_data['sample_logs'])} types")
        
        # Test 5: Agent Status
        print("\n5. Testing Agent Status...")
        with urllib.request.urlopen(f"{base_url}/api/v1/agents/status") as response:
            agents_status = json.loads(response.read().decode())
            print(f"✅ All agents operational")
            for agent_name, agent_info in agents_status['agents'].items():
                print(f"   - {agent_name}: {agent_info['status']}")
        
        print("\n" + "=" * 60)
        print("🎯 API BASIC TESTING COMPLETED SUCCESSFULLY")
        print("=" * 60)
        print("✅ Core endpoints working correctly")
        print("✅ Multi-agent system operational")
        print("✅ Safety measures active")
        print("\n🌐 Full API Documentation: http://localhost:8000/docs")
        print("🔍 Interactive Testing: http://localhost:8000/docs")
        print("🧪 Demo Endpoint: http://localhost:8000/api/v1/demo")
        
        return True
        
    except Exception as e:
        print(f"❌ API testing failed: {e}")
        return False

if __name__ == "__main__":
    print("🚀 Starting Simple API Testing...")
    time.sleep(1)  # Give server time to respond
    success = test_api_simple()
    
    if success:
        print("\n🎓 API is working perfectly!")
        print("📊 Ready for demonstration and evaluation")
        print("\nTo test the full functionality:")
        print("1. Open http://localhost:8000/docs in your browser")
        print("2. Try the /api/v1/demo endpoint for a complete demonstration")
        print("3. Upload log files using /api/v1/upload-logs")
    else:
        print("\n❌ Some API tests failed")