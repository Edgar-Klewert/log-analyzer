.PHONY: help build run stop restart logs clean test lint format shell analyze status setup

# Comando padrão (mostra ajuda)
.DEFAULT_GOAL := help

help: ## 📋 Mostra esta mensagem de ajuda
	@echo "════════════════════════════════════════════════════════════"
	@echo "  🔒 LOG ANALYZER - Comandos Disponíveis"
	@echo "════════════════════════════════════════════════════════════"
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-15s\033[0m %s\n", $$1, $$2}'
	@echo "════════════════════════════════════════════════════════════"

setup: ## 🔧 Cria estrutura inicial de diretórios
	@echo "📁 Criando estrutura de diretórios..."
	@mkdir -p logs output config tests
	@touch logs/.gitkeep output/.gitkeep
	@echo "✅ Estrutura criada!"

build: ## 🔨 Constrói a imagem Docker
	@echo "🔨 Construindo imagem Docker..."
	@docker-compose build
	@echo "✅ Imagem construída com sucesso!"

run: ## 🚀 Inicia o container
	@echo "🚀 Iniciando container..."
	@docker-compose up -d
	@echo "✅ Container iniciado!"

stop: ## 🛑 Para o container
	@echo "🛑 Parando container..."
	@docker-compose down
	@echo "✅ Container parado!"

restart: stop run ## 🔄 Reinicia o container

logs: ## 📜 Mostra logs do container em tempo real
	@docker-compose logs -f log-analyzer

status: ## 📊 Mostra status do container
	@docker-compose ps

clean: ## 🧹 Remove containers, volumes e imagens
	@echo "🧹 Limpando ambiente..."
	@docker-compose down -v --rmi all
	@echo "✅ Limpeza concluída!"

analyze: ## 🔍 Executa análise de logs
	@echo "🔍 Executando análise de logs..."
	@docker-compose run --rm log-analyzer python log_analyzer.py
	@echo "✅ Análise concluída!"

test: ## 🧪 Executa testes unitários
	@echo "🧪 Executando testes..."
	@docker-compose run --rm log-analyzer pytest tests/ -v --cov=.
	@echo "✅ Testes concluídos!"

lint: ## 🔍 Executa linting no código
	@echo "🔍 Executando linting..."
	@docker-compose run --rm log-analyzer flake8 . --max-line-length=100
	@docker-compose run --rm log-analyzer pylint log_analyzer.py
	@echo "✅ Linting concluído!"

format: ## ✨ Formata o código com black
	@echo "✨ Formatando código..."
	@docker-compose run --rm log-analyzer black . --line-length=100
	@echo "✅ Código formatado!"

shell: ## 💻 Abre shell no container
	@docker-compose exec log-analyzer /bin/bash

# Comandos compostos
full-check: lint test ## 🔎 Executa lint e testes
	@echo "✅ Verificação completa concluída!"

deploy: build test run ## 🚀 Build, testa e executa
	@echo "✅ Deploy concluído!"