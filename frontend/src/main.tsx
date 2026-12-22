import React from 'react'
import ReactDOM from 'react-dom/client'
import App from './App'
import '@fontsource-variable/outfit'
import '@fontsource-variable/jetbrains-mono'
import './style.css'
import './cases.css'
import './design/tokens.css'
import './design/prism.css'
import './design/components.css'
import './design/motion.css'
import './design/workspace.css'

ReactDOM.createRoot(document.getElementById('root')!).render(<React.StrictMode><App /></React.StrictMode>)
