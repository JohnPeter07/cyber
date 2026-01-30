"""
Supervisor Agent - Orchestrates multi-agent workflow and coordination
"""
import asyncio
import json
from typing import List, Dict, Optional, Any
from datetime import datetime, timedelta

# Optional import for loguru
try:
    from loguru import logger
except ImportError:
    import logging
    logger = logging.getLogger(__name__)
    logging.basicConfig(level=logging.INFO)

from agents.monitoring_agent import MonitoringAgent
from agents.detection_agent import DetectionAgent
from agents.analysis_agent import AnalysisAgent
from agents.knowledge_agent import KnowledgeAgent
from agents.response_agent import ResponseAgent


class SupervisorAgent:
    """
    Coordinates execution flow between all agents.
    Implements human-in-the-loop approval and decision validation.
    Manages the complete cybersecurity defense workflow.
    """
    
    def __init__(self):
        # Initialize all agents
        self.monitoring_agent = MonitoringAgent()
        self.detection_agent = DetectionAgent()
        self.analysis_agent = AnalysisAgent()
        self.knowledge_agent = KnowledgeAgent()
        self.response_agent = ResponseAgent()
        
        # Workflow state
        self.active_sessions = {}
        self.workflow_history = []
        self.human_approvals = []
        
        logger.info("Supervisor Agent initialized - Multi-agent system ready")
    
    async def process_security_logs(self, log_source: str, log_type: str = 'auto', 
                                  session_id: str = None) -> Dict:
        """
        Complete end-to-end processing of security logs through all agents
        
        Args:
            log_source: Log file path or content string
            log_type: Type of logs ('auth', 'network', 'system', 'auto')
            session_id: Optional session identifier
        
        Returns:
            Complete workflow results
        """
        if not session_id:
            session_id = f"SESSION-{datetime.now().strftime('%Y%m%d%H%M%S')}"
        
        logger.info(f"Starting security log processing - Session: {session_id}")
        
        workflow_result = {
            'session_id': session_id,
            'timestamp': datetime.now().isoformat(),
            'status': 'in_progress',
            'stages': {},
            'summary': {},
            'human_approvals_required': [],
            'recommendations': []
        }
        
        try:
            # Stage 1: Log Monitoring and Preprocessing
            logger.info("Stage 1: Log monitoring and preprocessing")
            monitoring_start = datetime.now()
            
            events = await self.monitoring_agent.ingest_logs(log_source, log_type)
            
            workflow_result['stages']['monitoring'] = {
                'status': 'completed',
                'duration': (datetime.now() - monitoring_start).total_seconds(),
                'events_processed': len(events),
                'agent': 'monitoring_agent'
            }
            
            if not events:
                workflow_result['status'] = 'completed'
                workflow_result['summary'] = {'message': 'No security events detected'}
                return workflow_result
            
            # Stage 2: Threat Detection
            logger.info("Stage 2: Threat detection and pattern analysis")
            detection_start = datetime.now()
            
            detection_results = await self.detection_agent.analyze_events(events)
            
            workflow_result['stages']['detection'] = {
                'status': 'completed',
                'duration': (datetime.now() - detection_start).total_seconds(),
                'threats_detected': len(detection_results['threats_detected']),
                'anomalies_found': len(detection_results['anomalies']),
                'agent': 'detection_agent'
            }
            
            threats = detection_results['threats_detected']
            if not threats:
                workflow_result['status'] = 'completed'
                workflow_result['summary'] = {
                    'message': 'No threats detected',
                    'events_analyzed': len(events),
                    'anomalies': len(detection_results['anomalies'])
                }
                return workflow_result
            
            # Stage 3: Threat Analysis
            logger.info("Stage 3: Advanced threat analysis")
            analysis_start = datetime.now()
            
            threat_analyses = await self.analysis_agent.analyze_multiple_threats(threats)
            
            workflow_result['stages']['analysis'] = {
                'status': 'completed',
                'duration': (datetime.now() - analysis_start).total_seconds(),
                'threats_analyzed': len(threat_analyses),
                'agent': 'analysis_agent'
            }
            
            # Stage 4: Knowledge Retrieval and Learning
            logger.info("Stage 4: Knowledge retrieval and historical analysis")
            knowledge_start = datetime.now()
            
            knowledge_results = []
            for analysis in threat_analyses:
                # Store incident in knowledge base
                incident_id = await self.knowledge_agent.store_incident(analysis)
                
                # Find similar incidents
                similar_incidents = await self.knowledge_agent.find_similar_incidents(analysis)
                
                # Get threat intelligence
                threat_intel = await self.knowledge_agent.get_threat_intelligence(
                    analysis.get('attack_type', 'unknown')
                )
                
                knowledge_results.append({
                    'incident_id': incident_id,
                    'similar_incidents': similar_incidents,
                    'threat_intelligence': threat_intel
                })
            
            workflow_result['stages']['knowledge'] = {
                'status': 'completed',
                'duration': (datetime.now() - knowledge_start).total_seconds(),
                'incidents_stored': len(knowledge_results),
                'agent': 'knowledge_agent'
            }
            
            # Stage 5: Response Planning
            logger.info("Stage 5: Response planning and recommendation")
            response_start = datetime.now()
            
            response_plans = []
            for i, analysis in enumerate(threat_analyses):
                similar_incidents = knowledge_results[i]['similar_incidents']
                response_plan = await self.response_agent.generate_response_plan(
                    analysis, similar_incidents
                )
                response_plans.append(response_plan)
            
            workflow_result['stages']['response'] = {
                'status': 'completed',
                'duration': (datetime.now() - response_start).total_seconds(),
                'response_plans': len(response_plans),
                'agent': 'response_agent'
            }
            
            # Stage 6: Human-in-the-Loop Validation
            logger.info("Stage 6: Preparing human approval requirements")
            
            approval_requests = self._prepare_approval_requests(
                threat_analyses, response_plans, knowledge_results
            )
            
            workflow_result['human_approvals_required'] = approval_requests
            workflow_result['status'] = 'awaiting_approval' if approval_requests else 'completed'
            
            # Generate comprehensive summary
            workflow_result['summary'] = self._generate_workflow_summary(
                events, detection_results, threat_analyses, response_plans, knowledge_results
            )
            
            # Store session
            self.active_sessions[session_id] = {
                'workflow_result': workflow_result,
                'threat_analyses': threat_analyses,
                'response_plans': response_plans,
                'knowledge_results': knowledge_results,
                'created_at': datetime.now().isoformat()
            }
            
            # Add to history
            self.workflow_history.append(workflow_result)
            
            logger.info(f"Workflow processing completed - Session: {session_id}")
            return workflow_result
            
        except Exception as e:
            logger.error(f"Error in workflow processing: {e}")
            workflow_result['status'] = 'error'
            workflow_result['error'] = str(e)
            return workflow_result
    
    def _prepare_approval_requests(self, analyses: List[Dict], response_plans: List[Dict], 
                                 knowledge_results: List[Dict]) -> List[Dict]:
        """Prepare human approval requests for critical decisions"""
        approval_requests = []
        
        for i, (analysis, response_plan) in enumerate(zip(analyses, response_plans)):
            # Determine if approval is needed based on severity and confidence
            severity = analysis.get('severity', 'low')
            confidence = analysis.get('confidence', 0.0)
            
            if severity in ['high', 'critical'] or confidence > 0.8:
                approval_request = {
                    'approval_id': f"APPR-{datetime.now().strftime('%Y%m%d%H%M%S')}-{i}",
                    'threat_id': analysis.get('threat_id'),
                    'attack_type': analysis.get('attack_type'),
                    'severity': severity,
                    'confidence': confidence,
                    'recommended_actions': [
                        {
                            'action': action['action'],
                            'description': action['description'],
                            'priority': action['priority'],
                            'automation_safe': action.get('automation_safe', False)
                        }
                        for action in response_plan['immediate_actions']
                    ],
                    'rationale': response_plan['rationale'],
                    'similar_incidents': len(knowledge_results[i]['similar_incidents']),
                    'approval_deadline': self._calculate_approval_deadline(severity),
                    'status': 'pending'
                }
                approval_requests.append(approval_request)
        
        return approval_requests
    
    def _calculate_approval_deadline(self, severity: str) -> str:
        """Calculate approval deadline based on threat severity"""
        from datetime import timedelta
        
        deadline_hours = {
            'critical': 1,
            'high': 4,
            'medium': 24,
            'low': 72
        }.get(severity, 24)
        
        deadline = datetime.now() + timedelta(hours=deadline_hours)
        return deadline.isoformat()
    
    def _generate_workflow_summary(self, events: List[Dict], detection_results: Dict,
                                 analyses: List[Dict], response_plans: List[Dict],
                                 knowledge_results: List[Dict]) -> Dict:
        """Generate comprehensive workflow summary"""
        # Threat severity distribution
        severity_counts = {}
        attack_types = {}
        
        for analysis in analyses:
            severity = analysis.get('severity', 'unknown')
            attack_type = analysis.get('attack_type', 'unknown')
            
            severity_counts[severity] = severity_counts.get(severity, 0) + 1
            attack_types[attack_type] = attack_types.get(attack_type, 0) + 1
        
        # Response strategy distribution
        response_strategies = {}
        for plan in response_plans:
            strategy = plan.get('response_strategy', 'unknown')
            response_strategies[strategy] = response_strategies.get(strategy, 0) + 1
        
        # Risk assessment
        high_risk_threats = sum(1 for a in analyses if a.get('severity') in ['high', 'critical'])
        overall_risk = 'high' if high_risk_threats > 0 else 'medium' if len(analyses) > 0 else 'low'
        
        return {
            'total_events_processed': len(events),
            'threats_identified': len(analyses),
            'severity_distribution': severity_counts,
            'attack_type_distribution': attack_types,
            'response_strategies': response_strategies,
            'overall_risk_level': overall_risk,
            'high_priority_threats': high_risk_threats,
            'response_plans_generated': len(response_plans),
            'historical_incidents_referenced': sum(len(kr['similar_incidents']) for kr in knowledge_results),
            'human_intervention_required': len([a for a in analyses if a.get('severity') in ['high', 'critical']]) > 0
        }
    
    async def process_human_approval(self, approval_id: str, decision: str, 
                                   approved_actions: List[str] = None, 
                                   comments: str = None) -> Dict:
        """
        Process human approval decision for response actions
        
        Args:
            approval_id: ID of the approval request
            decision: 'approved', 'rejected', or 'modified'
            approved_actions: List of approved action IDs (if modified)
            comments: Human comments/rationale
        
        Returns:
            Processing result
        """
        logger.info(f"Processing human approval: {approval_id} - Decision: {decision}")
        
        # Find the approval request
        approval_request = None
        session_data = None
        
        for session_id, session in self.active_sessions.items():
            for req in session['workflow_result'].get('human_approvals_required', []):
                if req['approval_id'] == approval_id:
                    approval_request = req
                    session_data = session
                    break
            if approval_request:
                break
        
        if not approval_request:
            return {'error': 'Approval request not found', 'approval_id': approval_id}
        
        # Process the decision
        approval_result = {
            'approval_id': approval_id,
            'decision': decision,
            'timestamp': datetime.now().isoformat(),
            'approved_actions': approved_actions or [],
            'comments': comments,
            'processed_by': 'supervisor_agent'
        }
        
        # Update approval status
        approval_request['status'] = decision
        approval_request['processed_at'] = datetime.now().isoformat()
        approval_request['comments'] = comments
        
        # Store approval record
        self.human_approvals.append(approval_result)
        
        if decision == 'approved':
            # Execute approved response plan
            threat_id = approval_request['threat_id']
            response_plan = next(
                (plan for plan in session_data['response_plans'] 
                 if plan.get('threat_id') == threat_id), None
            )
            
            if response_plan:
                # Get all immediate actions if no specific actions approved
                if not approved_actions:
                    approved_actions = [a['action'] for a in response_plan['immediate_actions']]
                
                # Execute response (simulation)
                execution_result = await self.response_agent.simulate_response_execution(
                    response_plan['plan_id'], approved_actions
                )
                
                approval_result['execution_result'] = execution_result
                
                # Learn from the response
                await self.knowledge_agent.learn_from_response(
                    approval_request.get('incident_id', ''),
                    {
                        'actions': approved_actions,
                        'lessons_learned': [comments] if comments else []
                    },
                    effectiveness=0.8  # Mock effectiveness score
                )
        
        logger.info(f"Human approval processed: {approval_id}")
        return approval_result
    
    async def get_session_status(self, session_id: str) -> Dict:
        """Get status of a specific session"""
        if session_id not in self.active_sessions:
            return {'error': 'Session not found', 'session_id': session_id}
        
        session = self.active_sessions[session_id]
        workflow_result = session['workflow_result']
        
        # Check for pending approvals
        pending_approvals = [
            req for req in workflow_result.get('human_approvals_required', [])
            if req.get('status') == 'pending'
        ]
        
        return {
            'session_id': session_id,
            'status': workflow_result['status'],
            'created_at': session['created_at'],
            'summary': workflow_result['summary'],
            'pending_approvals': len(pending_approvals),
            'stages_completed': len([s for s in workflow_result['stages'].values() if s['status'] == 'completed']),
            'total_stages': len(workflow_result['stages'])
        }
    
    def get_system_status(self) -> Dict:
        """Get overall system status and statistics"""
        active_sessions = len(self.active_sessions)
        pending_approvals = sum(
            len([req for req in session['workflow_result'].get('human_approvals_required', [])
                 if req.get('status') == 'pending'])
            for session in self.active_sessions.values()
        )
        
        # Agent statistics
        monitoring_stats = self.monitoring_agent.get_processing_stats()
        knowledge_stats = self.knowledge_agent.get_knowledge_statistics()
        response_stats = self.response_agent.get_response_statistics()
        
        return {
            'system_status': 'operational',
            'active_sessions': active_sessions,
            'pending_approvals': pending_approvals,
            'total_workflows': len(self.workflow_history),
            'agent_status': {
                'monitoring': 'operational',
                'detection': 'operational',
                'analysis': 'operational',
                'knowledge': 'operational',
                'response': 'operational'
            },
            'statistics': {
                'events_processed': monitoring_stats.get('total_events', 0),
                'incidents_stored': knowledge_stats.get('total_incidents', 0),
                'responses_executed': response_stats.get('total_responses', 0)
            },
            'safety_status': {
                'simulation_mode': True,
                'human_oversight': True,
                'real_system_impact': 'none'
            }
        }
    
    def get_workflow_history(self, limit: int = 10) -> List[Dict]:
        """Get recent workflow history"""
        return self.workflow_history[-limit:] if self.workflow_history else []
    
    async def cleanup_old_sessions(self, hours: int = 24):
        """Clean up old sessions to manage memory"""
        cutoff_time = datetime.now() - timedelta(hours=hours)
        
        sessions_to_remove = []
        for session_id, session in self.active_sessions.items():
            created_at = datetime.fromisoformat(session['created_at'])
            if created_at < cutoff_time:
                sessions_to_remove.append(session_id)
        
        for session_id in sessions_to_remove:
            del self.active_sessions[session_id]
        
        logger.info(f"Cleaned up {len(sessions_to_remove)} old sessions")


# Example usage and testing
async def test_supervisor_agent():
    """Test the complete multi-agent workflow"""
    from utils.parser import create_sample_logs
    
    supervisor = SupervisorAgent()
    sample_logs = create_sample_logs()
    
    print("\nTesting Complete Multi-Agent Workflow...")
    
    # Test with sample auth logs
    result = await supervisor.process_security_logs(
        sample_logs['auth_logs'], 
        'auth',
        'TEST-SESSION-001'
    )
    
    print(f"Workflow Result:")
    print(f"- Session ID: {result['session_id']}")
    print(f"- Status: {result['status']}")
    print(f"- Stages completed: {len(result['stages'])}")
    print(f"- Summary: {result['summary']}")
    print(f"- Human approvals required: {len(result.get('human_approvals_required', []))}")
    
    # Test system status
    system_status = supervisor.get_system_status()
    print(f"\nSystem Status: {system_status['system_status']}")
    print(f"- Active sessions: {system_status['active_sessions']}")
    print(f"- Pending approvals: {system_status['pending_approvals']}")
    
    # Simulate human approval if needed
    if result.get('human_approvals_required'):
        approval = result['human_approvals_required'][0]
        approval_result = await supervisor.process_human_approval(
            approval['approval_id'],
            'approved',
            comments='Approved for testing purposes'
        )
        print(f"\nApproval processed: {approval_result['decision']}")
    
    return supervisor


if __name__ == "__main__":
    asyncio.run(test_supervisor_agent())