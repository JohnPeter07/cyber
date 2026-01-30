"""
FastAPI main application for Cybersecurity Defense System
"""
import asyncio
import os
import sys
from typing import List, Dict, Optional
from datetime import datetime

from fastapi import FastAPI, HTTPException, UploadFile, File, Form, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel
import uvicorn

# Add parent directory to path for imports
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agents.supervisor_agent import SupervisorAgent
from utils.parser import create_sample_logs


# Pydantic models for API requests/responses
class LogProcessingRequest(BaseModel):
    log_content: str
    log_type: str = 'auto'
    session_id: Optional[str] = None


class ApprovalRequest(BaseModel):
    approval_id: str
    decision: str  # 'approved', 'rejected', 'modified'
    approved_actions: Optional[List[str]] = None
    comments: Optional[str] = None


class ThreatAnalysisResponse(BaseModel):
    session_id: str
    status: str
    summary: Dict
    stages: Dict
    human_approvals_required: List[Dict]


# Initialize FastAPI app
app = FastAPI(
    title="Autonomous Multi-Agent Cybersecurity Defense System",
    description="Academic cybersecurity defense system using multi-agent AI architecture",
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc"
)

# Add CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Configure appropriately for production
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Global supervisor agent instance
supervisor_agent = None


@app.on_event("startup")
async def startup_event():
    """Initialize the supervisor agent on startup"""
    global supervisor_agent
    supervisor_agent = SupervisorAgent()
    print("🚀 Cybersecurity Defense System initialized")
    print("📊 Multi-agent system ready for threat analysis")
    print("🔒 Running in SIMULATION MODE - no real system modifications")


@app.get("/")
async def root():
    """Root endpoint with system information"""
    return {
        "message": "Autonomous Multi-Agent Cybersecurity Defense System",
        "version": "1.0.0",
        "status": "operational",
        "mode": "simulation_only",
        "safety": "human_oversight_required",
        "docs": "/docs",
        "endpoints": {
            "process_logs": "/api/v1/process-logs",
            "upload_logs": "/api/v1/upload-logs",
            "system_status": "/api/v1/status",
            "approvals": "/api/v1/approvals",
            "sessions": "/api/v1/sessions"
        }
    }


@app.get("/api/v1/status")
async def get_system_status():
    """Get overall system status and statistics"""
    try:
        status = supervisor_agent.get_system_status()
        return JSONResponse(content=status)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error getting system status: {str(e)}")


@app.post("/api/v1/process-logs")
async def process_logs(request: LogProcessingRequest, background_tasks: BackgroundTasks):
    """
    Process security logs through the complete multi-agent pipeline
    """
    try:
        # Start background processing
        result = await supervisor_agent.process_security_logs(
            request.log_content,
            request.log_type,
            request.session_id
        )
        
        return JSONResponse(content=result)
        
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error processing logs: {str(e)}")


@app.post("/api/v1/upload-logs")
async def upload_logs(
    file: UploadFile = File(...),
    log_type: str = Form('auto'),
    session_id: Optional[str] = Form(None)
):
    """
    Upload and process log files
    """
    try:
        # Read file content
        content = await file.read()
        log_content = content.decode('utf-8')
        
        # Process through supervisor agent
        result = await supervisor_agent.process_security_logs(
            log_content,
            log_type,
            session_id
        )
        
        # Add file metadata
        result['file_info'] = {
            'filename': file.filename,
            'size': len(content),
            'content_type': file.content_type
        }
        
        return JSONResponse(content=result)
        
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error uploading logs: {str(e)}")


@app.get("/api/v1/sessions/{session_id}")
async def get_session_status(session_id: str):
    """Get status of a specific analysis session"""
    try:
        status = await supervisor_agent.get_session_status(session_id)
        
        if 'error' in status:
            raise HTTPException(status_code=404, detail=status['error'])
        
        return JSONResponse(content=status)
        
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error getting session status: {str(e)}")


@app.get("/api/v1/sessions")
async def get_workflow_history(limit: int = 10):
    """Get recent workflow history"""
    try:
        history = supervisor_agent.get_workflow_history(limit)
        return JSONResponse(content={
            'workflows': history,
            'total_count': len(history)
        })
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error getting workflow history: {str(e)}")


@app.get("/api/v1/approvals")
async def get_pending_approvals():
    """Get all pending human approvals"""
    try:
        pending_approvals = []
        
        # Collect pending approvals from all active sessions
        for session_id, session in supervisor_agent.active_sessions.items():
            workflow_result = session['workflow_result']
            for approval in workflow_result.get('human_approvals_required', []):
                if approval.get('status') == 'pending':
                    approval['session_id'] = session_id
                    pending_approvals.append(approval)
        
        return JSONResponse(content={
            'pending_approvals': pending_approvals,
            'count': len(pending_approvals)
        })
        
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error getting pending approvals: {str(e)}")


@app.post("/api/v1/approvals/{approval_id}")
async def process_approval(approval_id: str, request: ApprovalRequest):
    """Process human approval decision"""
    try:
        result = await supervisor_agent.process_human_approval(
            approval_id,
            request.decision,
            request.approved_actions,
            request.comments
        )
        
        if 'error' in result:
            raise HTTPException(status_code=404, detail=result['error'])
        
        return JSONResponse(content=result)
        
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error processing approval: {str(e)}")


@app.get("/api/v1/sample-logs")
async def get_sample_logs():
    """Get sample logs for testing"""
    try:
        sample_logs = create_sample_logs()
        return JSONResponse(content={
            'sample_logs': sample_logs,
            'description': 'Sample security logs for testing the system'
        })
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error generating sample logs: {str(e)}")


@app.post("/api/v1/demo")
async def run_demo():
    """Run a complete demo of the system with sample data"""
    try:
        sample_logs = create_sample_logs()
        
        # Process auth logs
        auth_result = await supervisor_agent.process_security_logs(
            sample_logs['auth_logs'],
            'auth',
            'DEMO-AUTH-SESSION'
        )
        
        # Process network logs
        network_result = await supervisor_agent.process_security_logs(
            sample_logs['network_logs'],
            'network',
            'DEMO-NETWORK-SESSION'
        )
        
        # Process system logs
        system_result = await supervisor_agent.process_security_logs(
            sample_logs['system_logs'],
            'system',
            'DEMO-SYSTEM-SESSION'
        )
        
        return JSONResponse(content={
            'demo_results': {
                'auth_analysis': auth_result,
                'network_analysis': network_result,
                'system_analysis': system_result
            },
            'summary': {
                'total_sessions': 3,
                'threats_detected': (
                    len(auth_result.get('summary', {}).get('attack_type_distribution', {})) +
                    len(network_result.get('summary', {}).get('attack_type_distribution', {})) +
                    len(system_result.get('summary', {}).get('attack_type_distribution', {}))
                ),
                'approvals_required': (
                    len(auth_result.get('human_approvals_required', [])) +
                    len(network_result.get('human_approvals_required', [])) +
                    len(system_result.get('human_approvals_required', []))
                )
            }
        })
        
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error running demo: {str(e)}")


@app.get("/api/v1/agents/status")
async def get_agents_status():
    """Get detailed status of all agents"""
    try:
        # Get statistics from each agent
        monitoring_stats = supervisor_agent.monitoring_agent.get_processing_stats()
        knowledge_stats = supervisor_agent.knowledge_agent.get_knowledge_statistics()
        response_stats = supervisor_agent.response_agent.get_response_statistics()
        analysis_stats = supervisor_agent.analysis_agent.get_threat_statistics()
        
        return JSONResponse(content={
            'agents': {
                'monitoring_agent': {
                    'status': 'operational',
                    'statistics': monitoring_stats
                },
                'detection_agent': {
                    'status': 'operational',
                    'statistics': {'detection_rules': len(supervisor_agent.detection_agent.detection_rules)}
                },
                'analysis_agent': {
                    'status': 'operational',
                    'statistics': analysis_stats
                },
                'knowledge_agent': {
                    'status': 'operational',
                    'statistics': knowledge_stats
                },
                'response_agent': {
                    'status': 'operational',
                    'statistics': response_stats
                },
                'supervisor_agent': {
                    'status': 'operational',
                    'statistics': {
                        'active_sessions': len(supervisor_agent.active_sessions),
                        'workflow_history': len(supervisor_agent.workflow_history)
                    }
                }
            },
            'system_health': 'excellent',
            'safety_mode': 'simulation_only'
        })
        
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error getting agents status: {str(e)}")


@app.delete("/api/v1/sessions/{session_id}")
async def delete_session(session_id: str):
    """Delete a specific session"""
    try:
        if session_id in supervisor_agent.active_sessions:
            del supervisor_agent.active_sessions[session_id]
            return JSONResponse(content={
                'message': f'Session {session_id} deleted successfully'
            })
        else:
            raise HTTPException(status_code=404, detail='Session not found')
            
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error deleting session: {str(e)}")


@app.post("/api/v1/cleanup")
async def cleanup_old_sessions(hours: int = 24):
    """Clean up old sessions"""
    try:
        await supervisor_agent.cleanup_old_sessions(hours)
        return JSONResponse(content={
            'message': f'Cleaned up sessions older than {hours} hours'
        })
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error cleaning up sessions: {str(e)}")


# Health check endpoint
@app.get("/health")
async def health_check():
    """Health check endpoint"""
    return {
        "status": "healthy",
        "timestamp": datetime.now().isoformat(),
        "system": "operational",
        "mode": "simulation_only"
    }


if __name__ == "__main__":
    print("🔐 Starting Autonomous Multi-Agent Cybersecurity Defense System")
    print("📚 Academic Final Year Project - Simulation Mode Only")
    print("🌐 API Documentation: http://localhost:8000/docs")
    print("🔍 System Status: http://localhost:8000/api/v1/status")
    print("🧪 Demo Endpoint: http://localhost:8000/api/v1/demo")
    
    uvicorn.run(
        "main:app",
        host="0.0.0.0",
        port=8000,
        reload=True,
        log_level="info"
    )