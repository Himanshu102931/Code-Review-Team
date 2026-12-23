from collections.abc import Awaitable, Callable

from pydantic import BaseModel, ConfigDict

from app.agents.models import ModelPlan, make_agent, usage_limits
from app.agents.prompts import ROUTER_PROMPT, wrap_untrusted
from app.auth import AuthContext
from app.schemas import ReviewMode


class RouteResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mode: ReviewMode


async def classify_request(
    query: str,
    auth: AuthContext,
    emit: Callable[[str, dict[str, object]], Awaitable[None]],
) -> tuple[ReviewMode, ModelPlan, object]:
    agent, plan = make_agent(RouteResult, auth, "router", ROUTER_PROMPT)
    prompt = f"Classify this user request:\n{wrap_untrusted('user request', query)}"
    await emit("metric", {"llm_call": 1})
    try:
        result = await agent.run(prompt, usage_limits=usage_limits())
    finally:
        await plan.close()
    return result.output.mode, plan, result
