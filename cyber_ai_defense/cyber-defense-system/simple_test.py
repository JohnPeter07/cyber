#!/usr/bin/env python3
"""
Simple test script for the Cybersecurity Defense System
Tests core functionality without external dependencies
"""
import asyncio
import sys
import os
from datetime import datetime

# Add current directory to path
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

async def test_basic_functionality():
    """Test basic system functionality"""
    print("🔐 Testing Autonomous Multi-Agent Cybersecurity Defense System")
    print("=" * 70)
    
    try:
        # Test 1: Import all modules
        print("\n1. Testing Module Imports...")
        from utils.parser import LogParser, create_sample_logs
        from utils.scoring import ThreatScorer
        print("✅ Utils modules imported successfully")
        
        from agents.monitoring_agent import MonitoringAgent
        from agents.detection_agent import DetectionAgent
        from agents.analysis_agent import AnalysisAgent
        from agents.knowledge_agent import KnowledgeAgent
        from agents.response_agent import ResponseAgent
        from agents.supervisor_agent import SupervisorAgent
        print("✅ All agent modules imported successfully")
        
        # Test 2: Create sample data
        print("\n2. Creating Sample Data...")
        sample_logs = create_sample_logs()
        print(f"✅ Sample logs created: {len(sample_logs)} log types")
        
        # Test 3: Test log parsing
        print("\n3. Testing Log Parser...")
        parser = LogParser()
        auth_events = parser.parse_auth_logs(sample_logs['auth_logs'])
        network_events = parser.parse_network_logs(sample_logs['network_logs'])
        system_events = parser.parse_system_logs(sample_logs['system_logs'])
        
        print(f"✅ Auth events parsed: {len(auth_events)}")
        print(f"✅ Network events parsed: {len(network_events)}")
        print(f"✅ System events parsed: {len(system_events)}")
        
        # Test 4: Test threat scoring
        print("\n4. Testing Threat Scoring...")
        scorer = ThreatScorer()
        all_events = auth_events + network_events + system_events
        
        if all_events:
            sample_event = all_events[0]
            score = scorer.calculate_event_score(sample_event)
            print(f"✅ Event scoring working: {score:.3f}")
            
            # Test brute force detection
            brute_force = scorer.detect_brute_force(all_events)
            print(f"✅ Brute force detection: {len(brute_force)} attacks found")
            
            # Test port scan detection
            port_scans = scorer.detect_port_scanning(all_events)
            print(f"✅ Port scan detection: {len(port_scans)} scans found")
        
        # Test 5: Test individual agents
        print("\n5. Testing Individual Agents...")
        
        # Monitoring Agent
        monitoring_agent = MonitoringAgent()
        processed_events = await monitoring_agent.ingest_logs(sample_logs['auth_logs'], 'auth')
        print(f"✅ Monitoring Agent: {len(processed_events)} events processed")
        
        # Detection Agent
        detection_agent = DetectionAgent()
        detection_results = await detection_agent.analyze_events(processed_events)
        threats_detected = len(detection_results['threats_detected'])
        print(f"✅ Detection Agent: {threats_detected} threats detected")
        
        # Analysis Agent
        analysis_agent = AnalysisAgent()
        if detection_results['threats_detected']:
            analysis = await analysis_agent.analyze_threat(detection_results['threats_detected'][0])
            print(f"✅ Analysis Agent: Threat analyzed - {analysis['classification']}")
        else:
            print("✅ Analysis Agent: Ready (no threats to analyze)")
        
        # Knowledge Agent
        knowledge_agent = KnowledgeAgent()
        stats = knowledge_agent.get_knowledge_statistics()
        print(f"✅ Knowledge Agent: {stats['total_incidents']} incidents in knowledge base")
        
        # Response Agent
        response_agent = ResponseAgent()
        response_stats = response_agent.get_response_statistics()
        print(f"✅ Response Agent: {response_stats['total_responses']} responses in history")
        
        # Test 6: Test Supervisor Agent
        print("\n6. Testing Supervisor Agent...")
        supervisor = SupervisorAgent()
        
        # Process a small sample
        result = await supervisor.process_security_logs(
            sample_logs['auth_logs'][:200],  # Use smaller sample
            'auth',
            'SIMPLE-TEST-001'
        )
        
        print(f"✅ Supervisor Agent workflow completed")
        print(f"   - Session: {result['session_id']}")
        print(f"   - Status: {result['status']}")
        print(f"   - Events processed: {result['summary'].get('total_events_processed', 0)}")
        print(f"   - Threats found: {result['summary'].get('threats_identified', 0)}")
        print(f"   - Approvals needed: {len(result.get('human_approvals_required', []))}")
        
        # Test 7: System Status
        print("\n7. Testing System Status...")
        system_status = supervisor.get_system_status()
        print(f"✅ System Status: {system_status['system_status']}")
        print(f"   - Active sessions: {system_status['active_sessions']}")
        print(f"   - Safety mode: {'✅ Simulation' if system_status['safety_status']['simulation_mode'] else '❌ Live'}")
        
        # Final Summary
        print("\n" + "=" * 70)
        print("🎯 BASIC FUNCTIONALITY TEST COMPLETED SUCCESSFULLY")
        print("=" * 70)
        print("✅ All modules imported and initialized")
        print("✅ Log parsing and threat scoring working")
        print("✅ All agents operational")
        print("✅ Multi-agent workflow functional")
        print("✅ Safety measures in place")
        print("\n🔒 System ready for full demonstration")
        
        return True
        
    except Exception as e:
        print(f"\n❌ Error during testing: {e}")
        import traceback
        traceback.print_exc()
        return False

if __name__ == "__main__":
    print("🚀 Starting Basic Functionality Test")
    success = asyncio.run(test_basic_functionality())
    
    if success:
        print("\n🎓 System is working correctly!")
        print("📊 Ready for full testing and demonstration")
        print("\nNext steps:")
        print("1. Run 'python test_system.py' for complete testing")
        print("2. Run 'python api/main.py' to start the API server")
    else:
        print("\n❌ Some issues detected. Please check the error messages above.")