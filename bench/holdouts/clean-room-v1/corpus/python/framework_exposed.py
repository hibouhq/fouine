def exposed_web(app, snippet):
    app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True)
    return mark_safe(snippet)
