# -*- coding: utf-8 -*-
"""统一 LLM 客户端（零第三方依赖，纯 Python 标准库实现）。

协议：OpenAI 兼容的 /chat/completions（DeepSeek / OpenAI / 智谱 / 通义 / 本地 Ollama）。
密钥优先级：LLM_API_KEY > DEEPSEEK_API_KEY > OPENAI_API_KEY > ZHIPUAI_API_KEY > DASHSCOPE_API_KEY
环境变量：
  LLM_BACKEND = auto | deepseek | openai_compatible | ollama
  LLM_MODEL   = 模型名（deepseek 默认 deepseek-chat；ollama 默认 qwen2.5:7b）
  LLM_BASE_URL = 自定义 API 地址
"""
import json
import os
import time
import urllib.error
import urllib.request

import config  # noqa: F401  触发 .env 加载

_BACKOFF = [1.5, 3.0, 6.0, 10.0, 15.0]
_FATAL_HTTP = (400, 401, 403, 404)  # 参数/鉴权错误：重试无意义


class LLMClient:
    """同步聊天客户端，带指数退避重试；线程安全（每请求独立连接）。"""

    def __init__(self, model=None, base_url=None, api_key=None,
                 temperature=0.0, max_tokens=1024, timeout=180.0):
        env = os.environ
        backend = (env.get("LLM_BACKEND") or "auto").strip().lower()
        model = model or env.get("LLM_MODEL")
        base_url = base_url or env.get("LLM_BASE_URL")
        api_key = (api_key or env.get("LLM_API_KEY") or env.get("DEEPSEEK_API_KEY")
                   or env.get("OPENAI_API_KEY") or env.get("ZHIPUAI_API_KEY")
                   or env.get("DASHSCOPE_API_KEY"))

        normalized = (base_url or "").replace("localhost", "127.0.0.1")
        is_ollama = backend == "ollama" or normalized.startswith("http://127.0.0.1:11434")
        if is_ollama:
            base_url = base_url or "http://127.0.0.1:11434/v1"
            api_key = api_key or "ollama"
            model = model or env.get("OLLAMA_MODEL") or "qwen2.5:7b"
        else:
            base_url = base_url or "https://api.deepseek.com"
            model = model or "deepseek-chat"
        if not api_key:
            raise RuntimeError(
                "未找到 LLM API key。请设置环境变量 DEEPSEEK_API_KEY（或 LLM_API_KEY），"
                "或改用本地 Ollama（LLM_BACKEND=ollama）。参考 .env.example。")

        self.model = model
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.temperature = temperature
        self.max_tokens = max_tokens
        self.timeout = timeout
        self.total_tokens = 0
        self._endpoint = self.base_url + "/chat/completions"

    def chat(self, system, user, temperature=None):
        """单轮对话，返回回复文本；网络/限流错误自动指数退避重试（最多 5 次）。"""
        t = self.temperature if temperature is None else temperature
        payload = {
            "model": self.model,
            "messages": [{"role": "system", "content": system},
                         {"role": "user", "content": user}],
            "temperature": t,
            "max_tokens": self.max_tokens,
        }
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        last_err = "unknown"
        for attempt in range(5):
            req = urllib.request.Request(
                self._endpoint, data=data, method="POST",
                headers={"Content-Type": "application/json",
                         "Authorization": "Bearer " + self.api_key})
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    body = json.loads(resp.read().decode("utf-8"))
                content = (body.get("choices") or [{}])[0].get("message", {}).get("content") or ""
                usage = body.get("usage") or {}
                self.total_tokens += int(usage.get("total_tokens") or 0)
                return content
            except urllib.error.HTTPError as e:
                try:
                    detail = e.read().decode("utf-8")[:300]
                except Exception:
                    detail = ""
                last_err = f"HTTP {e.code}: {detail}"
                if e.code in _FATAL_HTTP:
                    break
            except Exception as e:  # noqa: BLE001 超时/连接重置等
                last_err = str(e)
            if attempt < 4:
                time.sleep(_BACKOFF[attempt])
        raise RuntimeError(f"LLM 调用失败（已重试）：{last_err}")
