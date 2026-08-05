"""GF Patterns module for detecting vulnerabilities using gf tool."""

import asyncio
import tempfile
import os
import json
from typing import List, Dict, Set, Any
from collections import defaultdict
from ..base_module import BaseModule, ModuleResult
from core.context import ReconContext


class GFPatternsModule(BaseModule):
    """GF Patterns module for detecting vulnerabilities using gf tool."""
    
    @property
    def dependencies(self) -> list:
        return ['smart_finder']  # Run after smart finder has all URLs
    
    @property
    def output_keys(self) -> list:
        return ['gf_findings']
    
    # GF patterns to check (matching the patterns from 1ndianl33t/Gf-Patterns)
    GF_PATTERNS = {
        'xss': 'xss.json',
        'sqli': 'sqli.json',
        'lfi': 'lfi.json',
        'rce': 'rce.json',
        'ssrf': 'ssrf.json',
        'redirect': 'redirect.json',
        'ssti': 'ssti.json',
        'idor': 'idor.json',
        'debug_logic': 'debug_logic.json',
        'interestingparams': 'interestingparams.json'
    }
    
    async def run(self, context: ReconContext) -> ModuleResult:
        """Run gf patterns on URLs to find vulnerabilities."""
        
        if not context.urls:
            self.logger.warning("No URLs to scan with gf")
            return ModuleResult(success=False, error="No URLs", metadata={'skipped': True})
        
        self.logger.info(f"🔍 GF: Running vulnerability patterns on {len(context.urls)} URLs")
        
        # Check if gf is installed
        try:
            test_process = await asyncio.create_subprocess_exec(
                'gf', '-list',
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            await test_process.communicate()
        except FileNotFoundError:
            self.logger.error("gf not found in PATH")
            self.logger.info("Install gf: go install github.com/tomnomnom/gf@latest")
            self.logger.info("Install patterns: git clone https://github.com/1ndianl33t/Gf-Patterns ~/.gf")
            return ModuleResult(success=False, error="gf not found", metadata={'skipped': True})
        
        # Create temporary file with all URLs
        with tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='.txt') as f:
            f.write('\n'.join(context.urls))
            temp_file = f.name
        
        all_findings = {
            'xss': [],
            'sqli': [],
            'lfi': [],
            'rce': [],
            'ssrf': [],
            'redirect': [],
            'ssti': [],
            'idor': [],
            'debug_logic': [],
            'interestingparams': []
        }
        
        try:
            # Run gf for each pattern
            for pattern_name, pattern_file in self.GF_PATTERNS.items():
                self.logger.debug(f"Running gf pattern: {pattern_name}")
                
                try:
                    # Run gf on the URL list
                    process = await asyncio.create_subprocess_exec(
                        'gf', pattern_name, temp_file,
                        stdout=asyncio.subprocess.PIPE,
                        stderr=asyncio.subprocess.PIPE
                    )
                    
                    try:
                        stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=120)
                        
                        if process.returncode == 0 and stdout:
                            matches = stdout.decode('utf-8', errors='ignore').strip().split('\n')
                            
                            for match in matches:
                                if match.strip():
                                    all_findings[pattern_name].append({
                                        'pattern': pattern_name,
                                        'url': match.strip(),
                                        'type': 'gf_match'
                                    })
                            
                            if matches and matches[0]:
                                self.logger.info(f"✅ GF {pattern_name.upper()}: found {len([m for m in matches if m.strip()])} potential vulnerabilities")
                        else:
                            stderr_msg = stderr.decode()[:100] if stderr else ""
                            if stderr_msg and "no pattern found" not in stderr_msg.lower():
                                self.logger.debug(f"GF {pattern_name} had no matches or error: {stderr_msg}")
                    
                    except asyncio.TimeoutError:
                        self.logger.debug(f"GF pattern {pattern_name} timed out")
                        process.kill()
                        await process.wait()
                
                except Exception as e:
                    self.logger.debug(f"GF pattern {pattern_name} failed: {e}")
            
            # Calculate statistics
            statistics = {}
            total_findings = 0
            for pattern_name, findings in all_findings.items():
                count = len(findings)
                statistics[pattern_name] = count
                total_findings += count
            
            self.logger.info(f"🎯 GF completed: {total_findings} total potential vulnerabilities found")
            
            # Show breakdown
            for pattern_name, count in statistics.items():
                if count > 0:
                    self.logger.info(f"   - {pattern_name.upper()}: {count}")
            
        except Exception as e:
            self.logger.error(f"GF execution failed: {e}")
            return ModuleResult(success=False, error=str(e))
        finally:
            if os.path.exists(temp_file):
                os.unlink(temp_file)
        
        return ModuleResult(
            success=True,
            data={
                'findings': all_findings,
                'statistics': statistics,
                'total_findings': total_findings
            },
            metadata={
                'source': 'gf',
                'total_vulnerabilities': total_findings,
                'by_pattern': statistics
            }
        )
    
    def update_context(self, context: ReconContext, result: ModuleResult) -> None:
        """Update context with vulnerabilities found."""
        if result.success and result.data:
            context.module_results['gf_findings'] = result.data
            
            # Add vulnerabilities to context
            for pattern_name, findings in result.data.get('findings', {}).items():
                for finding in findings:
                    severity = self._get_severity(pattern_name)
                    context.add_vulnerability(
                        vuln_type=pattern_name.upper(),
                        location=finding['url'],
                        evidence=f"GF pattern match for {pattern_name}",
                        severity=severity
                    )
    
    def _get_severity(self, pattern_name: str) -> str:
        """Get severity based on vulnerability type."""
        severities = {
            'rce': 'critical',
            'sqli': 'high',
            'lfi': 'high',
            'ssrf': 'high',
            'xss': 'medium',
            'ssti': 'high',
            'idor': 'medium',
            'redirect': 'low',
            'debug_logic': 'low',
            'interestingparams': 'info'
        }
        return severities.get(pattern_name, 'medium')