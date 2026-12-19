def rails_protected(params)
  params.permit(:name)
  "<b>static</b>".html_safe
end
