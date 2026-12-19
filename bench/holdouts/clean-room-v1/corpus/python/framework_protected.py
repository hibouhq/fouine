def protected_web(app):
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["https://app.example.invalid"],
        allow_credentials=True,
    )
    return mark_safe("<p>static</p>")
