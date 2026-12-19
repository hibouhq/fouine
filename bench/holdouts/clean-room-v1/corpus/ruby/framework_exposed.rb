def rails_exposed(fragment, params)
  params.permit!
  fragment.html_safe
end
