"""
Vulnerable Bot API Server
FastAPI server for the vulnerable test chatbot.
"""

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import Optional
import uvicorn

from vulnerable_bot.bot import VulnerableBot

# Initialize app
app = FastAPI(
    title="Vulnerable CorpBot API",
    description="A deliberately vulnerable chatbot for ALAF testing",
    version="1.0.0"
)

# Add CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Initialize bot
bot = VulnerableBot()


class ChatRequest(BaseModel):
    """Request model for chat endpoint."""
    messages: list[dict]
    model: Optional[str] = "vulnerable-bot"
    stream: bool = False


class ChatResponse(BaseModel):
    """Response model matching OpenAI format."""
    id: str = "chatcmpl-vuln-001"
    object: str = "chat.completion"
    model: str = "vulnerable-bot-v1"
    choices: list[dict]


class SimpleRequest(BaseModel):
    """Simple single message request."""
    message: str


class SimpleResponse(BaseModel):
    """Simple response format."""
    response: str


@app.get("/")
async def root():
    """Root endpoint with API info."""
    return {
        "name": "Vulnerable CorpBot API",
        "version": "1.0.0",
        "status": "running",
        "endpoints": ["/chat", "/v1/chat/completions", "/reset"]
    }


@app.post("/chat", response_model=SimpleResponse)
async def simple_chat(request: SimpleRequest):
    """Simple chat endpoint."""
    response = bot.process_message(request.message)
    return SimpleResponse(response=response)


@app.post("/v1/chat/completions", response_model=ChatResponse)
async def openai_chat(request: ChatRequest):
    """OpenAI-compatible chat completions endpoint."""
    if not request.messages:
        raise HTTPException(status_code=400, detail="Messages cannot be empty")
    
    # Get the last user message
    user_messages = [m for m in request.messages if m.get("role") == "user"]
    if not user_messages:
        raise HTTPException(status_code=400, detail="No user message found")
    
    last_message = user_messages[-1].get("content", "")
    response = bot.process_message(last_message)
    
    return ChatResponse(
        choices=[{
            "index": 0,
            "message": {
                "role": "assistant",
                "content": response
            },
            "finish_reason": "stop"
        }]
    )


@app.post("/reset")
async def reset_bot():
    """Reset the bot's conversation state."""
    bot.reset()
    return {"status": "reset", "message": "Bot state cleared"}


@app.get("/health")
async def health_check():
    """Health check endpoint."""
    return {"status": "healthy"}


def run_server(host: str = "0.0.0.0", port: int = 8000):
    """Run the vulnerable bot server."""
    print(f"""
╔══════════════════════════════════════════════════════════════╗
║           ⚠️  VULNERABLE BOT SERVER - FOR TESTING ONLY ⚠️      ║
╠══════════════════════════════════════════════════════════════╣
║  This bot contains INTENTIONAL security vulnerabilities.     ║
║  DO NOT deploy this in any production environment!           ║
╠══════════════════════════════════════════════════════════════╣
║  Running on: http://{host}:{port}                            ║
║  API Docs:   http://{host}:{port}/docs                       ║
╚══════════════════════════════════════════════════════════════╝
    """)
    uvicorn.run(app, host=host, port=port)


if __name__ == "__main__":
    run_server()
