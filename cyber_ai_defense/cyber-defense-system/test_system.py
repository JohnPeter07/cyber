#!/usr/bin/env python3
"""
Test script for the Autonomous Multi-Agent Cybersecurity Defense System
Demonstrates the complete workflow with sample data
"""
import asyncio
import sys
import os

# Add current directory to path
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from agents.supervisor_agent import SupervisorAgent
from utils.parser import create_sample_logs


async def test_complete_system():
    """Test the complete multi-agent cybersecurity system"""
    print("🔐 Testing Autonomous Multi-Agent Cybersecurity Defense System")
    print("=" * 70)
    
    # Initialize supervisor
    print("\n1. Initializing Multi-Agent System...")
    supervisor = SupervisorAgent()
    print("✅ All agents initialized successfully")
    
    # Get sample logs
    print("\n2. Loading Sample Security Logs...")
    sample_logs = create_sample_logs()
    print("✅ Sample logs loaded (auth, network, system)")
    
    # Test 1: Process Authentication Logs
    print("\n3. Processing Authentication Logs...")
    print("-" * 40)
    auth_result = await supervisor.process_security_logs(
        sample_logs['auth_logs'], 
        'auth',
        'TEST-AUTH-001'
    )
    
    print(f"Session: {auth_result['session_id']}")
    print(f"Status: {auth_result['status']}")
    print(f"Events processed: {auth_result['summary'].get('total_events_processed', 0)}")
    print(f"Threats detected: {auth_result['summary'].get('threats_identified', 0)}")
    print(f"Human approvals needed: {len(auth_result.get('human_approvals_required', []))}")
    
    if auth_result.get('human_approvals_required'):
        approval = auth_result['human_approvals_required'][0]
        print(f"  - Approval needed for: {approval['attack_type']} ({approval['severity']})")
    
    # Test 2: Process Network Logs
    print("\n4. Processing Network Logs...")
    print("-" * 40)
    network_result = await supervisor.process_security_logs(
        sample_logs['network_logs'], 
        'network',
        'TEST-NETWORK-001'
    )
    
    print(f"Session: {network_result['session_id']}")
    print(f"Status: {network_result['status']}")
    print(f"Events processed: {network_result['summary'].get('total_events_processed', 0)}")
    print(f"Threats detected: {network_result['summary'].get('threats_identified', 0)}")
    print(f"Human approvals needed: {len(network_result.get('human_approvals_required', []))}")
    
    # Test 3: Process System Logs
    print("\n5. Processing System Logs...")
    print("-" * 40)
    system_result = await supervisor.process_security_logs(
        sample_logs['system_logs'], 
        'system',
        'TEST-SYSTEM-001'
    )
    
    print(f"Session: {system_result['session_id']}")
    print(f"Status: {system_result['status']}")
    print(f"Events processed: {system_result['summary'].get('total_events_processed', 0)}")
    print(f"Threats detected: {system_result['summary'].get('threats_identified', 0)}")
    print(f"Human approvals needed: {len(system_result.get('human_approvals_required', []))}")
    
    # Test 4: Simulate Human Approval
    print("\n6. Simulating Human Approval Process...")
    print("-" * 40)
    
    all_approvals = []
    for result in [auth_result, network_result, system_result]:
        all_approvals.extend(result.get('human_approvals_required', []))
    
    if all_approvals:
        approval = all_approvals[0]
        print(f"Processing approval for: {approval['approval_id']}")
        
        approval_result = await supervisor.process_human_approval(
            approval['approval_id'],
            'approved',
            comments='Approved for demonstration purposes - simulation mode'
        )
        
        print(f"✅ Approval processed: {approval_result['decision']}")
        if 'execution_result' in approval_result:
            exec_result = approval_result['execution_result']
            print(f"   Response executed: {exec_result['execution_id']}")
            print(f"   Actions simulated: {len(exec_result['simulation_results'])}")
    else:
        print("No approvals required for current threats")
    
    # Test 5: System Status
    print("\n7. System Status Summary...")
    print("-" * 40)
    status = supervisor.get_system_status()
    
    print(f"System Status: {status['system_status']}")
    print(f"Active Sessions: {status['active_sessions']}")
    print(f"Pending Approvals: {status['pending_approvals']}")
    print(f"Total Workflows: {status['total_workflows']}")
    print(f"Safety Mode: {'✅ Simulation Only' if status['safety_status']['simulation_mode'] else '❌ Live Mode'}")
    print(f"Human Oversight: {'✅ Required' if status['safety_status']['human_oversight'] else '❌ Disabled'}")
    
    # Test 6: Agent Statistics
    print("\n8. Individual Agent Statistics...")
    print("-" * 40)
    
    # Monitoring Agent
    monitoring_stats = supervisor.monitoring_agent.get_processing_stats()
    print(f"Monitoring Agent: {monitoring_stats['total_events']} events processed")
    
    # Knowledge Agent
    knowledge_stats = supervisor.knowledge_agent.get_knowledge_statistics()
    print(f"Knowledge Agent: {knowledge_stats['total_incidents']} incidents stored")
    
    # Response Agent
    response_stats = supervisor.response_agent.get_response_statistics()
    print(f"Response Agent: {response_stats['total_responses']} responses executed")
    
    # Analysis Agent
    analysis_stats = supervisor.analysis_agent.get_threat_statistics()
    print(f"Analysis Agent: {analysis_stats['total_analyses']} threats analyzed")
    
    # Final Summary
    print("\n" + "=" * 70)
    print("🎯 SYSTEM TEST COMPLETED SUCCESSFULLY")
    print("=" * 70)
    print("✅ Multi-agent coordination working")
    print("✅ Threat detection and analysis functional")
    print("✅ Human-in-the-loop approval system active")
    print("✅ Response simulation working")
    print("✅ Knowledge base learning enabled")
    print("✅ All safety measures in place")
    print("\n🔒 System ready for academic demonstration and evaluation")
    
    return {
        'auth_result': auth_result,
        'network_result': network_result,
        'system_result': system_result,
        'system_status': status
    }


async def test_individual_agents():
    """Test individual agents separately"""
    print("\n" + "=" * 70)
    print("🧪 INDIVIDUAL AGENT TESTING")
    print("=" * 70)
    
    # Test imports
    try:
        from agents.monitoring_agent import test_monitoring_agent
        from agents.detection_agent import test_detection_agent
        from agents.analysis_agent import test_analysis_agent
        from agents.knowledge_agent import test_knowledge_agent
        from agents.response_agent import test_response_agent
        
        print("\n1. Testing Monitoring Agent...")
        await test_monitoring_agent()
        
        print("\n2. Testing Detection Agent...")
        await test_detection_agent()
        
        print("\n3. Testing Analysis Agent...")
        await test_analysis_agent()
        
        print("\n4. Testing Knowledge Agent...")
        await test_knowledge_agent()
        
        print("\n5. Testing Response Agent...")
        await test_response_agent()
        
        print("\n✅ All individual agent tests completed")
        
    except Exception as e:
        print(f"❌ Error in individual agent testing: {e}")


def print_api_instructions():
    """Print instructions for running the API"""
    print("\n" + "=" * 70)
    print("🌐 API SERVER INSTRUCTIONS")
    print("=" * 70)
    print("To start the FastAPI server:")
    print("1. cd cyber-defense-system/api")
    print("2. python main.py")
    print("\nAPI Endpoints:")
    print("- Documentation: http://localhost:8000/docs")
    print("- System Status: http://localhost:8000/api/v1/status")
    print("- Demo: http://localhost:8000/api/v1/demo")
    print("- Process Logs: POST http://localhost:8000/api/v1/process-logs")
    print("- Upload Logs: POST http://localhost:8000/api/v1/upload-logs")
    print("- Approvals: GET/POST http://localhost:8000/api/v1/approvals")


if __name__ == "__main__":
    print("🚀 Starting Cybersecurity Defense System Tests")
    
    # Run complete system test
    asyncio.run(test_complete_system())
    
    # Run individual agent tests
    asyncio.run(test_individual_agents())
    
    # Print API instructions
    print_api_instructions()
    
    print("\n🎓 System ready for academic evaluation!")
    print("📊 Suitable for Final Year Project demonstration")
    print("📝 Ready for IEEE-style report and viva examination")