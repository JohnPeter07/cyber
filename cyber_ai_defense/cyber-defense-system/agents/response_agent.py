"""
Response Agent - Mitigation recommendation and simulation
"""
import asyncio
import json
from typing import List, Dict, Optional, Tuple
from datetime import datetime, timedelta

# Optional import for loguru
try:
    from loguru import logger
except ImportError:
    import logging
    logger = logging.getLogger(__name__)
    logging.basicConfig(level=logging.INFO)


class ResponseAgent:
    """
    Suggests mitigation actions for detected threats.
    All actions are simulation-based for safety and ethics.
    Requires human approval before any response execution.
    """
    
    def __init__(self):
        self.response_templates = self._initialize_response_templates()
        self.response_history = []
        self.pending_approvals = []
        logger.info("Response Agent initialized - SIMULATION MODE ONLY")
    
    def _initialize_response_templates(self) -> Dict:
        """Initialize response templates for different attack types"""
        return {
            'brute_force': {
                'immediate_actions': [
                    {
                        'action': 'block_ip',
                        'description': 'Block source IP address temporarily',
                        'priority': 'high',
                        'automation_safe': True,
                        'simulation_only': True
                    },
                    {
                        'action': 'rate_limit',
                        'description': 'Implement rate limiting on authentication endpoints',
                        'priority': 'high',
                        'automation_safe': True,
                        'simulation_only': True
                    },
                    {
                        'action': 'alert_admin',
                        'description': 'Send immediate alert to security administrator',
                        'priority': 'medium',
                        'automation_safe': True,
                        'simulation_only': False
                    }
                ],
                'follow_up_actions': [
                    {
                        'action': 'account_lockout',
                        'description': 'Implement account lockout policies',
                        'priority': 'medium',
                        'automation_safe': False,
                        'simulation_only': True
                    },
                    {
                        'action': 'mfa_enforcement',
                        'description': 'Enforce multi-factor authentication',
                        'priority': 'low',
                        'automation_safe': False,
                        'simulation_only': True
                    }
                ]
            },
            'port_scan': {
                'immediate_actions': [
                    {
                        'action': 'monitor_ip',
                        'description': 'Increase monitoring for source IP',
                        'priority': 'medium',
                        'automation_safe': True,
                        'simulation_only': True
                    },
                    {
                        'action': 'firewall_rule',
                        'description': 'Add firewall rule to limit port access',
                        'priority': 'high',
                        'automation_safe': False,
                        'simulation_only': True
                    },
                    {
                        'action': 'alert_admin',
                        'description': 'Alert administrator of reconnaissance activity',
                        'priority': 'medium',
                        'automation_safe': True,
                        'simulation_only': False
                    }
                ],
                'follow_up_actions': [
                    {
                        'action': 'network_segmentation',
                        'description': 'Review and enhance network segmentation',
                        'priority': 'low',
                        'automation_safe': False,
                        'simulation_only': True
                    },
                    {
                        'action': 'honeypot_deployment',
                        'description': 'Consider deploying honeypots',
                        'priority': 'low',
                        'automation_safe': False,
                        'simulation_only': True
                    }
                ]
            },
            'privilege_escalation': {
                'immediate_actions': [
                    {
                        'action': 'restrict_user',
                        'description': 'Temporarily restrict user privileges',
                        'priority': 'high',
                        'automation_safe': False,
                        'simulation_only': True
                    },
                    {
                        'action': 'audit_logs',
                        'description': 'Enable detailed audit logging',
                        'priority': 'high',
                        'automation_safe': True,
                        'simulation_only': True
                    },
                    {
                        'action': 'alert_admin',
                        'description': 'Immediate alert for privilege escalation',
                        'priority': 'high',
                        'automation_safe': True,
                        'simulation_only': False
                    }
                ],
                'follow_up_actions': [
                    {
                        'action': 'investigate_account',
                        'description': 'Investigate user account for compromise',
                        'priority': 'high',
                        'automation_safe': False,
                        'simulation_only': True
                    },
                    {
                        'action': 'pam_implementation',
                        'description': 'Implement Privileged Access Management',
                        'priority': 'medium',
                        'automation_safe': False,
                        'simulation_only': True
                    }
                ]
            },
            'malware': {
                'immediate_actions': [
                    {
                        'action': 'isolate_system',
                        'description': 'Isolate affected system from network',
                        'priority': 'critical',
                        'automation_safe': False,
                        'simulation_only': True
                    },
                    {
                        'action': 'full_scan',
                        'description': 'Perform comprehensive malware scan',
                        'priority': 'high',
                        'automation_safe': True,
                        'simulation_only': True
                    },
                    {
                        'action': 'alert_admin',
                        'description': 'Critical alert for malware detection',
                        'priority': 'critical',
                        'automation_safe': True,
                        'simulation_only': False
                    }
                ],
                'follow_up_actions': [
                    {
                        'action': 'forensic_analysis',
                        'description': 'Conduct forensic analysis of malware',
                        'priority': 'high',
                        'automation_safe': False,
                        'simulation_only': True
                    },
                    {
                        'action': 'backup_restore',
                        'description': 'Consider restoration from clean backup',
                        'priority': 'medium',
                        'automation_safe': False,
                        'simulation_only': True
                    }
                ]
            },
            'traffic_spike': {
                'immediate_actions': [
                    {
                        'action': 'rate_limit',
                        'description': 'Implement traffic rate limiting',
                        'priority': 'high',
                        'automation_safe': True,
                        'simulation_only': True
                    },
                    {
                        'action': 'monitor_resources',
                        'description': 'Monitor system resource usage',
                        'priority': 'medium',
                        'automation_safe': True,
                        'simulation_only': True
                    }
                ],
                'follow_up_actions': [
                    {
                        'action': 'ddos_protection',
                        'description': 'Enhance DDoS protection measures',
                        'priority': 'medium',
                        'automation_safe': False,
                        'simulation_only': True
                    }
                ]
            }
        }
    
    async def generate_response_plan(self, threat_analysis: Dict, similar_incidents: List[Dict] = None) -> Dict:
        """
        Generate comprehensive response plan for a threat
        
        Args:
            threat_analysis: Analysis result from analysis agent
            similar_incidents: Similar historical incidents from knowledge agent
        
        Returns:
            Detailed response plan with actions and rationale
        """
        logger.info(f"Generating response plan for {threat_analysis.get('attack_type', 'unknown')} threat")
        
        attack_type = threat_analysis.get('attack_type', 'unknown')
        severity = threat_analysis.get('severity', 'low')
        confidence = threat_analysis.get('confidence', 0.0)
        
        # Get base response template
        template = self.response_templates.get(attack_type, self._get_default_template())
        
        # Customize based on severity and confidence
        customized_actions = self._customize_actions(template, severity, confidence)
        
        # Incorporate lessons from similar incidents
        if similar_incidents:
            customized_actions = self._incorporate_historical_lessons(customized_actions, similar_incidents)
        
        # Generate response plan
        response_plan = {
            'plan_id': f"RESP-{datetime.now().strftime('%Y%m%d%H%M%S')}",
            'timestamp': datetime.now().isoformat(),
            'threat_id': threat_analysis.get('threat_id'),
            'attack_type': attack_type,
            'severity': severity,
            'confidence': confidence,
            'response_strategy': self._determine_response_strategy(severity, confidence),
            'immediate_actions': customized_actions['immediate'],
            'follow_up_actions': customized_actions['follow_up'],
            'estimated_timeline': self._calculate_timeline(customized_actions),
            'resource_requirements': self._estimate_resources(customized_actions),
            'risk_assessment': self._assess_response_risks(customized_actions),
            'approval_required': True,  # Always require human approval
            'simulation_mode': True,    # Always in simulation mode
            'rationale': self._generate_rationale(threat_analysis, customized_actions),
            'success_metrics': self._define_success_metrics(attack_type),
            'generated_by': 'response_agent'
        }
        
        # Add to pending approvals
        self.pending_approvals.append(response_plan)
        
        logger.info(f"Generated response plan {response_plan['plan_id']} with {len(customized_actions['immediate'])} immediate actions")
        
        return response_plan
    
    def _get_default_template(self) -> Dict:
        """Get default response template for unknown attack types"""
        return {
            'immediate_actions': [
                {
                    'action': 'investigate',
                    'description': 'Conduct manual investigation',
                    'priority': 'medium',
                    'automation_safe': False,
                    'simulation_only': True
                },
                {
                    'action': 'alert_admin',
                    'description': 'Alert administrator of unknown threat',
                    'priority': 'medium',
                    'automation_safe': True,
                    'simulation_only': False
                }
            ],
            'follow_up_actions': [
                {
                    'action': 'update_rules',
                    'description': 'Update detection rules based on findings',
                    'priority': 'low',
                    'automation_safe': False,
                    'simulation_only': True
                }
            ]
        }
    
    def _customize_actions(self, template: Dict, severity: str, confidence: float) -> Dict:
        """Customize actions based on threat severity and confidence"""
        immediate_actions = []
        follow_up_actions = []
        
        # Adjust priorities based on severity
        severity_multiplier = {
            'critical': 1.5,
            'high': 1.2,
            'medium': 1.0,
            'low': 0.8
        }.get(severity, 1.0)
        
        # Process immediate actions
        for action in template.get('immediate_actions', []):
            customized_action = action.copy()
            
            # Adjust priority based on severity and confidence
            if confidence > 0.8 and severity in ['high', 'critical']:
                if customized_action['priority'] == 'medium':
                    customized_action['priority'] = 'high'
                elif customized_action['priority'] == 'low':
                    customized_action['priority'] = 'medium'
            
            # Add confidence-based recommendations
            customized_action['confidence_level'] = confidence
            customized_action['recommended'] = confidence > 0.6
            
            immediate_actions.append(customized_action)
        
        # Process follow-up actions
        for action in template.get('follow_up_actions', []):
            customized_action = action.copy()
            customized_action['confidence_level'] = confidence
            customized_action['recommended'] = confidence > 0.5
            follow_up_actions.append(customized_action)
        
        return {
            'immediate': immediate_actions,
            'follow_up': follow_up_actions
        }
    
    def _incorporate_historical_lessons(self, actions: Dict, similar_incidents: List[Dict]) -> Dict:
        """Incorporate lessons learned from similar historical incidents"""
        if not similar_incidents:
            return actions
        
        # Extract successful response patterns
        successful_actions = []
        for incident_data in similar_incidents:
            incident = incident_data.get('incident', {})
            resolution = incident.get('resolution', {})
            
            if resolution and resolution.get('effectiveness', 0) > 0.7:
                successful_actions.extend(resolution.get('response_actions', []))
        
        # Add proven successful actions if not already present
        existing_actions = [a['action'] for a in actions['immediate'] + actions['follow_up']]
        
        for successful_action in set(successful_actions):
            if successful_action not in existing_actions:
                # Add as follow-up action with historical evidence
                actions['follow_up'].append({
                    'action': successful_action,
                    'description': f'Action proven effective in similar incidents',
                    'priority': 'medium',
                    'automation_safe': False,
                    'simulation_only': True,
                    'historical_evidence': True,
                    'success_rate': self._calculate_success_rate(successful_action, similar_incidents)
                })
        
        return actions
    
    def _calculate_success_rate(self, action: str, similar_incidents: List[Dict]) -> float:
        """Calculate success rate for an action based on historical data"""
        total_uses = 0
        successful_uses = 0
        
        for incident_data in similar_incidents:
            incident = incident_data.get('incident', {})
            resolution = incident.get('resolution', {})
            
            if action in resolution.get('response_actions', []):
                total_uses += 1
                if resolution.get('effectiveness', 0) > 0.7:
                    successful_uses += 1
        
        return successful_uses / total_uses if total_uses > 0 else 0.0
    
    def _determine_response_strategy(self, severity: str, confidence: float) -> str:
        """Determine overall response strategy"""
        if severity == 'critical' and confidence > 0.8:
            return 'aggressive_containment'
        elif severity in ['high', 'critical']:
            return 'active_response'
        elif severity == 'medium' and confidence > 0.7:
            return 'monitored_response'
        else:
            return 'investigative_response'
    
    def _calculate_timeline(self, actions: Dict) -> Dict:
        """Calculate estimated timeline for response actions"""
        immediate_duration = len(actions['immediate']) * 15  # 15 minutes per action
        follow_up_duration = len(actions['follow_up']) * 60   # 1 hour per follow-up action
        
        return {
            'immediate_phase': f"{immediate_duration} minutes",
            'follow_up_phase': f"{follow_up_duration // 60} hours",
            'total_estimated': f"{(immediate_duration + follow_up_duration) // 60} hours"
        }
    
    def _estimate_resources(self, actions: Dict) -> Dict:
        """Estimate resource requirements for response"""
        automation_count = sum(1 for a in actions['immediate'] + actions['follow_up'] if a.get('automation_safe'))
        manual_count = sum(1 for a in actions['immediate'] + actions['follow_up'] if not a.get('automation_safe'))
        
        return {
            'automated_actions': automation_count,
            'manual_actions': manual_count,
            'personnel_required': max(1, manual_count // 3),
            'estimated_cost': 'low' if manual_count < 3 else 'medium' if manual_count < 6 else 'high'
        }
    
    def _assess_response_risks(self, actions: Dict) -> Dict:
        """Assess risks associated with response actions"""
        high_risk_actions = [a for a in actions['immediate'] + actions['follow_up'] 
                           if a.get('priority') == 'critical' and not a.get('automation_safe')]
        
        return {
            'overall_risk': 'low',  # Always low in simulation mode
            'high_risk_actions': len(high_risk_actions),
            'mitigation_required': len(high_risk_actions) > 0,
            'simulation_mode': True,
            'real_system_impact': 'none'
        }
    
    def _generate_rationale(self, threat_analysis: Dict, actions: Dict) -> str:
        """Generate rationale for the response plan"""
        attack_type = threat_analysis.get('attack_type', 'unknown')
        severity = threat_analysis.get('severity', 'low')
        confidence = threat_analysis.get('confidence', 0.0)
        
        rationale = f"Response plan generated for {attack_type} attack with {severity} severity " \
                   f"and {confidence:.2f} confidence. "
        
        immediate_count = len(actions['immediate'])
        follow_up_count = len(actions['follow_up'])
        
        rationale += f"Plan includes {immediate_count} immediate actions and {follow_up_count} " \
                    f"follow-up actions. All actions are simulation-based and require human approval " \
                    f"before execution to ensure safety and compliance."
        
        return rationale
    
    def _define_success_metrics(self, attack_type: str) -> List[str]:
        """Define success metrics for response effectiveness"""
        base_metrics = [
            'Threat containment achieved',
            'No lateral movement detected',
            'System availability maintained'
        ]
        
        attack_specific_metrics = {
            'brute_force': ['Failed login attempts stopped', 'Account security enhanced'],
            'port_scan': ['Reconnaissance activity blocked', 'Network visibility improved'],
            'privilege_escalation': ['Unauthorized access prevented', 'Privilege controls strengthened'],
            'malware': ['Malware removed/contained', 'System integrity restored'],
            'traffic_spike': ['Normal traffic levels restored', 'Service availability maintained']
        }
        
        return base_metrics + attack_specific_metrics.get(attack_type, [])
    
    async def simulate_response_execution(self, plan_id: str, approved_actions: List[str]) -> Dict:
        """
        Simulate execution of approved response actions
        
        Args:
            plan_id: ID of the response plan
            approved_actions: List of approved action IDs
        
        Returns:
            Simulation results
        """
        logger.info(f"Simulating execution of response plan {plan_id}")
        
        # Find the plan
        plan = next((p for p in self.pending_approvals if p['plan_id'] == plan_id), None)
        if not plan:
            return {'error': 'Plan not found', 'plan_id': plan_id}
        
        # Simulate execution
        execution_results = {
            'execution_id': f"EXEC-{datetime.now().strftime('%Y%m%d%H%M%S')}",
            'plan_id': plan_id,
            'timestamp': datetime.now().isoformat(),
            'approved_actions': approved_actions,
            'simulation_results': [],
            'overall_success': True,
            'execution_time': '0 minutes (simulated)',
            'real_impact': 'none - simulation only'
        }
        
        # Simulate each approved action
        all_actions = plan['immediate_actions'] + plan['follow_up_actions']
        for action in all_actions:
            if action['action'] in approved_actions:
                sim_result = self._simulate_action(action)
                execution_results['simulation_results'].append(sim_result)
        
        # Store execution record
        self.response_history.append(execution_results)
        
        # Remove from pending approvals
        self.pending_approvals = [p for p in self.pending_approvals if p['plan_id'] != plan_id]
        
        logger.info(f"Simulated execution complete for {plan_id}")
        return execution_results
    
    def _simulate_action(self, action: Dict) -> Dict:
        """Simulate execution of a single action"""
        return {
            'action': action['action'],
            'description': action['description'],
            'simulated_outcome': 'success',
            'execution_time': '30 seconds (simulated)',
            'impact': 'simulated only - no real system changes',
            'effectiveness': 0.85,  # Mock effectiveness score
            'notes': f"Simulated execution of {action['action']} completed successfully"
        }
    
    def get_pending_approvals(self) -> List[Dict]:
        """Get list of response plans pending approval"""
        return self.pending_approvals
    
    def get_response_history(self, limit: int = 10) -> List[Dict]:
        """Get recent response execution history"""
        return self.response_history[-limit:] if self.response_history else []
    
    def get_response_statistics(self) -> Dict:
        """Get statistics about response activities"""
        if not self.response_history:
            return {'total_responses': 0}
        
        attack_types = {}
        success_rates = []
        
        for response in self.response_history:
            # Extract attack type from plan (would need to store this)
            success_rates.append(response.get('overall_success', False))
        
        return {
            'total_responses': len(self.response_history),
            'pending_approvals': len(self.pending_approvals),
            'average_success_rate': sum(success_rates) / len(success_rates) if success_rates else 0,
            'simulation_mode': True,
            'safety_compliance': 'full'
        }


# Example usage and testing
async def test_response_agent():
    """Test the response agent with sample data"""
    from agents.analysis_agent import test_analysis_agent
    from agents.knowledge_agent import test_knowledge_agent
    
    # Get sample analysis and knowledge data
    analyses = await test_analysis_agent()
    knowledge_agent = await test_knowledge_agent()
    
    agent = ResponseAgent()
    
    print("\nTesting Response Agent...")
    
    if analyses:
        # Generate response plan
        analysis = analyses[0]
    