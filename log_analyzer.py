from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import List, Dict, Optional, Set
from collections import defaultdict
from enum import Enum
import re
import logging
import json
from pathlib import Path


# ============================================================================
# CONFIGURAÇÕES E MODELOS DE DADOS
# ============================================================================

class SeverityLevel(Enum):
    """Níveis de severidade dos alertas"""
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


@dataclass
class LogEntry:
    """Representa uma entrada de log"""
    timestamp: datetime
    username: str
    ip_address: str
    action: str
    success: bool
    user_agent: Optional[str] = None
    raw_log: str = ""
    
    def __post_init__(self):
        """Validação de dados"""
        if not self.username or not self.ip_address:
            raise ValueError("Username e IP são obrigatórios")


@dataclass
class SecurityAlert:
    """Representa um alerta de segurança"""
    alert_id: str
    timestamp: datetime
    severity: SeverityLevel
    alert_type: str
    description: str
    affected_user: Optional[str] = None
    source_ip: Optional[str] = None
    evidence: List[str] = field(default_factory=list)
    
    def to_dict(self) -> Dict:
        """Converte para dicionário para serialização"""
        return {
            "alert_id": self.alert_id,
            "timestamp": self.timestamp.isoformat(),
            "severity": self.severity.value,
            "alert_type": self.alert_type,
            "description": self.description,
            "affected_user": self.affected_user,
            "source_ip": self.source_ip,
            "evidence": self.evidence
        }


# ============================================================================
# PARSERS DE LOGS
# ============================================================================

class LogParser(ABC):
    """Interface para parsers de logs"""
    
    @abstractmethod
    def parse(self, log_line: str) -> Optional[LogEntry]:
        """Parse uma linha de log"""
        pass


class SSHLogParser(LogParser):
    """Parser para logs SSH (auth.log)"""
    
    PATTERNS = {
        'failed_password': re.compile(
            r'(\w+\s+\d+\s+\d+:\d+:\d+).*Failed password for (?:invalid user )?(\w+) from ([\d.]+)'
        ),
        'accepted_password': re.compile(
            r'(\w+\s+\d+\s+\d+:\d+:\d+).*Accepted password for (\w+) from ([\d.]+)'
        ),
        'invalid_user': re.compile(
            r'(\w+\s+\d+\s+\d+:\d+:\d+).*Invalid user (\w+) from ([\d.]+)'
        )
    }
    
    def parse(self, log_line: str) -> Optional[LogEntry]:
        """Parse linha de log SSH"""
        for action, pattern in self.PATTERNS.items():
            match = pattern.search(log_line)
            if match:
                timestamp_str, username, ip = match.groups()
                timestamp = self._parse_timestamp(timestamp_str)
                
                return LogEntry(
                    timestamp=timestamp,
                    username=username,
                    ip_address=ip,
                    action=action,
                    success='accepted' in action,
                    raw_log=log_line
                )
        return None
    
    def _parse_timestamp(self, timestamp_str: str) -> datetime:
        """Converte timestamp do log para datetime"""
        try:
            current_year = datetime.now().year
            return datetime.strptime(
                f"{current_year} {timestamp_str}", 
                "%Y %b %d %H:%M:%S"
            )
        except ValueError:
            return datetime.now()


class WebLogParser(LogParser):
    """Parser para logs de aplicações web (Apache/Nginx)"""
    
    PATTERN = re.compile(
        r'([\d.]+) - (\S+) \[(.*?)\] "(\w+) (.*?) HTTP/.*?" (\d+)'
    )
    
    def parse(self, log_line: str) -> Optional[LogEntry]:
        """Parse linha de log web"""
        match = self.PATTERN.search(log_line)
        if match:
            ip, username, timestamp_str, method, path, status = match.groups()
            
            if '/login' in path.lower() or '/auth' in path.lower():
                timestamp = self._parse_timestamp(timestamp_str)
                success = status.startswith('2')
                
                return LogEntry(
                    timestamp=timestamp,
                    username=username if username != '-' else 'anonymous',
                    ip_address=ip,
                    action='web_login',
                    success=success,
                    raw_log=log_line
                )
        return None
    
    def _parse_timestamp(self, timestamp_str: str) -> datetime:
        """Parse timestamp do log web"""
        try:
            return datetime.strptime(timestamp_str, "%d/%b/%Y:%H:%M:%S %z")
        except ValueError:
            return datetime.now()


# ============================================================================
# DETECTORES DE ANOMALIAS
# ============================================================================

class AnomalyDetector(ABC):
    """Interface para detectores de anomalias"""
    
    @abstractmethod
    def analyze(self, logs: List[LogEntry]) -> List[SecurityAlert]:
        """Analisa logs e retorna alertas"""
        pass


class BruteForceDetector(AnomalyDetector):
    """Detecta tentativas de força bruta"""
    
    def __init__(self, threshold: int = 5, time_window: int = 300):
        self.threshold = threshold
        self.time_window = timedelta(seconds=time_window)
    
    def analyze(self, logs: List[LogEntry]) -> List[SecurityAlert]:
        """Detecta padrões de força bruta"""
        alerts = []
        failed_attempts = defaultdict(list)
        
        for log in logs:
            if not log.success:
                key = (log.ip_address, log.username)
                failed_attempts[key].append(log)
        
        for (ip, username), attempts in failed_attempts.items():
            attempts.sort(key=lambda x: x.timestamp)
            
            for i, attempt in enumerate(attempts):
                window_attempts = [
                    a for a in attempts[i:]
                    if a.timestamp - attempt.timestamp <= self.time_window
                ]
                
                if len(window_attempts) >= self.threshold:
                    alert = SecurityAlert(
                        alert_id=f"BF-{ip}-{int(attempt.timestamp.timestamp())}",
                        timestamp=datetime.now(),
                        severity=SeverityLevel.HIGH,
                        alert_type="BRUTE_FORCE_ATTEMPT",
                        description=f"Detectadas {len(window_attempts)} tentativas falhadas de login em {self.time_window.seconds}s",
                        affected_user=username,
                        source_ip=ip,
                        evidence=[a.raw_log for a in window_attempts[:5]]
                    )
                    alerts.append(alert)
                    break
        
        return alerts


class SuspiciousIPDetector(AnomalyDetector):
    """Detecta acessos de IPs suspeitos"""
    
    def __init__(self, blacklist_file: Optional[str] = None):
        self.blacklist: Set[str] = set()
        if blacklist_file:
            self._load_blacklist(blacklist_file)
    
    def _load_blacklist(self, filepath: str):
        """Carrega lista de IPs bloqueados"""
        try:
            with open(filepath, 'r') as f:
                self.blacklist = {line.strip() for line in f if line.strip()}
        except FileNotFoundError:
            logging.warning(f"Arquivo de blacklist não encontrado: {filepath}")
    
    def analyze(self, logs: List[LogEntry]) -> List[SecurityAlert]:
        """Detecta acessos de IPs na blacklist"""
        alerts = []
        detected_ips = set()
        
        for log in logs:
            if log.ip_address in self.blacklist and log.ip_address not in detected_ips:
                detected_ips.add(log.ip_address)
                
                alert = SecurityAlert(
                    alert_id=f"SIP-{log.ip_address}-{int(log.timestamp.timestamp())}",
                    timestamp=datetime.now(),
                    severity=SeverityLevel.CRITICAL,
                    alert_type="BLACKLISTED_IP_ACCESS",
                    description=f"Tentativa de acesso de IP na blacklist",
                    affected_user=log.username,
                    source_ip=log.ip_address,
                    evidence=[log.raw_log]
                )
                alerts.append(alert)
        
        return alerts


class UnusualTimeDetector(AnomalyDetector):
    """Detecta acessos em horários incomuns"""
    
    def __init__(self, start_hour: int = 22, end_hour: int = 6):
        self.start_hour = start_hour
        self.end_hour = end_hour
    
    def analyze(self, logs: List[LogEntry]) -> List[SecurityAlert]:
        """Detecta logins fora do horário comercial"""
        alerts = []
        suspicious_logins = []
        
        for log in logs:
            if log.success:
                hour = log.timestamp.hour
                if hour >= self.start_hour or hour < self.end_hour:
                    suspicious_logins.append(log)
        
        by_user = defaultdict(list)
        for log in suspicious_logins:
            by_user[log.username].append(log)
        
        for username, user_logs in by_user.items():
            if len(user_logs) > 0:
                alert = SecurityAlert(
                    alert_id=f"UT-{username}-{int(datetime.now().timestamp())}",
                    timestamp=datetime.now(),
                    severity=SeverityLevel.MEDIUM,
                    alert_type="UNUSUAL_TIME_ACCESS",
                    description=f"Login bem-sucedido em horário incomum (22h-6h)",
                    affected_user=username,
                    source_ip=user_logs[0].ip_address,
                    evidence=[log.raw_log for log in user_logs[:3]]
                )
                alerts.append(alert)
        
        return alerts


# ============================================================================
# SISTEMA DE ALERTAS
# ============================================================================

class AlertHandler(ABC):
    """Interface para manipuladores de alertas"""
    
    @abstractmethod
    def send_alert(self, alert: SecurityAlert) -> bool:
        """Envia um alerta"""
        pass


class ConsoleAlertHandler(AlertHandler):
    """Exibe alertas no console"""
    
    def send_alert(self, alert: SecurityAlert) -> bool:
        """Imprime alerta no console"""
        print("\n" + "="*70)
        print(f"🚨 ALERTA DE SEGURANÇA - {alert.severity.value}")
        print("="*70)
        print(f"ID: {alert.alert_id}")
        print(f"Tipo: {alert.alert_type}")
        print(f"Timestamp: {alert.timestamp}")
        print(f"Descrição: {alert.description}")
        if alert.affected_user:
            print(f"Usuário: {alert.affected_user}")
        if alert.source_ip:
            print(f"IP de Origem: {alert.source_ip}")
        if alert.evidence:
            print("\nEvidências:")
            for i, evidence in enumerate(alert.evidence[:3], 1):
                print(f"  {i}. {evidence[:100]}...")
        print("="*70 + "\n")
        return True


class FileAlertHandler(AlertHandler):
    """Salva alertas em arquivo JSON"""
    
    def __init__(self, output_file: str = "alerts.json"):
        self.output_file = Path(output_file)
        self.output_file.parent.mkdir(parents=True, exist_ok=True)
    
    def send_alert(self, alert: SecurityAlert) -> bool:
        """Salva alerta em arquivo"""
        try:
            alerts = []
            if self.output_file.exists():
                with open(self.output_file, 'r') as f:
                    alerts = json.load(f)
            
            alerts.append(alert.to_dict())
            
            with open(self.output_file, 'w') as f:
                json.dump(alerts, f, indent=2)
            
            return True
        except Exception as e:
            logging.error(f"Erro ao salvar alerta: {e}")
            return False


# ============================================================================
# ANALISADOR PRINCIPAL
# ============================================================================

class LogAnalyzer:
    """Sistema principal de análise de logs"""
    
    def __init__(
        self,
        parsers: List[LogParser],
        detectors: List[AnomalyDetector],
        alert_handlers: List[AlertHandler]
    ):
        self.parsers = parsers
        self.detectors = detectors
        self.alert_handlers = alert_handlers
        self.logger = self._setup_logger()
    
    def _setup_logger(self) -> logging.Logger:
        """Configura sistema de logging"""
        logger = logging.getLogger(__name__)
        logger.setLevel(logging.INFO)
        
        handler = logging.StreamHandler()
        formatter = logging.Formatter(
            '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
        )
        handler.setFormatter(formatter)
        logger.addHandler(handler)
        
        return logger
    
    def process_log_file(self, log_file: str) -> List[SecurityAlert]:
        """Processa arquivo de log"""
        self.logger.info(f"Processando arquivo: {log_file}")
        
        log_entries = []
        
        try:
            with open(log_file, 'r', encoding='utf-8', errors='ignore') as f:
                for line_num, line in enumerate(f, 1):
                    line = line.strip()
                    if not line:
                        continue
                    
                    for parser in self.parsers:
                        try:
                            entry = parser.parse(line)
                            if entry:
                                log_entries.append(entry)
                                break
                        except Exception as e:
                            self.logger.warning(
                                f"Erro ao parsear linha {line_num}: {e}"
                            )
        except FileNotFoundError:
            self.logger.error(f"Arquivo não encontrado: {log_file}")
            return []
        except Exception as e:
            self.logger.error(f"Erro ao processar arquivo: {e}")
            return []
        
        self.logger.info(f"Total de entradas parseadas: {len(log_entries)}")
        
        all_alerts = []
        for detector in self.detectors:
            try:
                alerts = detector.analyze(log_entries)
                all_alerts.extend(alerts)
                self.logger.info(
                    f"{detector.__class__.__name__}: {len(alerts)} alertas"
                )
            except Exception as e:
                self.logger.error(
                    f"Erro no detector {detector.__class__.__name__}: {e}"
                )
        
        for alert in all_alerts:
            for handler in self.alert_handlers:
                try:
                    handler.send_alert(alert)
                except Exception as e:
                    self.logger.error(f"Erro ao enviar alerta: {e}")
        
        return all_alerts


# ============================================================================
# FUNÇÃO PRINCIPAL
# ============================================================================

def main():
    """Função principal de exemplo"""
    
    parsers = [
        SSHLogParser(),
        WebLogParser()
    ]
    
    detectors = [
        BruteForceDetector(threshold=5, time_window=300),
        SuspiciousIPDetector(blacklist_file="config/blacklist.txt"),
        UnusualTimeDetector(start_hour=22, end_hour=6)
    ]
    
    alert_handlers = [
        ConsoleAlertHandler(),
        FileAlertHandler(output_file="output/alerts.json")
    ]
    
    analyzer = LogAnalyzer(
        parsers=parsers,
        detectors=detectors,
        alert_handlers=alert_handlers
    )
    
    # Processa logs
    alerts = analyzer.process_log_file("logs/auth.log")
    
    print(f"\n✅ Análise concluída: {len(alerts)} alertas gerados")


if __name__ == "__main__":
    main()