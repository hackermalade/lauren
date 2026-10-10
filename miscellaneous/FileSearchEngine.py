import hashlib
import sys
from pathlib import Path
import re
from datetime import datetime
import os

class FileSearchEngine:
    """Advanced file search with pattern matching"""
    
    def __init__(self, root_path, callback=None):
        self.root_path = Path(root_path)
        self.callback = callback
        self.results = []
        self.running = False
        self.found_count = 0
        
    def search(self, pattern, search_type='all', content_search=False, case_sensitive=False, 
               min_size=None, max_size=None, date_from=None, date_to=None):
        """Search for files matching pattern"""
        self.running = True
        self.results = []
        self.found_count = 0
        
        # Compile regex if needed
        if pattern.startswith('regex:'):
            regex_pattern = pattern[6:]
            try:
                flags = 0 if case_sensitive else re.IGNORECASE
                regex = re.compile(regex_pattern, flags)
                use_regex = True
            except:
                use_regex = False
        else:
            use_regex = False
        
        # Walk through directory
        for root, dirs, files in os.walk(self.root_path):
            if not self.running:
                break
                
            # Check directories if needed
            if search_type in ['all', 'folders']:
                for d in dirs:
                    if self._matches_pattern(d, pattern, use_regex, regex, case_sensitive):
                        full_path = Path(root) / d
                        if self._check_size_date(full_path, min_size, max_size, date_from, date_to):
                            self.results.append({
                                'path': full_path,
                                'type': 'folder',
                                'size': self._get_size(full_path),
                                'modified': datetime.fromtimestamp(full_path.stat().st_mtime)
                            })
                            self.found_count += 1
                            
                            if self.callback:
                                self.callback(self.found_count, full_path)
            
            # Check files
            if search_type in ['all', 'files']:
                for f in files:
                    if self._matches_pattern(f, pattern, use_regex, regex, case_sensitive):
                        full_path = Path(root) / f
                        if self._check_size_date(full_path, min_size, max_size, date_from, date_to):
                            # Check content if needed
                            if content_search:
                                if self._search_content(full_path, pattern, case_sensitive):
                                    self.results.append({
                                        'path': full_path,
                                        'type': 'file',
                                        'size': full_path.stat().st_size,
                                        'modified': datetime.fromtimestamp(full_path.stat().st_mtime)
                                    })
                            else:
                                self.results.append({
                                    'path': full_path,
                                    'type': 'file',
                                    'size': full_path.stat().st_size,
                                    'modified': datetime.fromtimestamp(full_path.stat().st_mtime)
                                })
                            
                            self.found_count += 1
                            
                            if self.callback:
                                self.callback(self.found_count, full_path)
        
        return self.results
    
    def search_by_extension(self, extensions):
        """Search files by extension"""
        self.running = True
        self.results = []
        self.found_count = 0
        
        ext_set = set(ext.lower() for ext in extensions)
        
        for root, dirs, files in os.walk(self.root_path):
            if not self.running:
                break
                
            for f in files:
                ext = Path(f).suffix.lower()
                if ext in ext_set or any(f.lower().endswith(e.lower()) for e in extensions):
                    full_path = Path(root) / f
                    self.results.append({
                        'path': full_path,
                        'type': 'file',
                        'size': full_path.stat().st_size,
                        'modified': datetime.fromtimestamp(full_path.stat().st_mtime)
                    })
                    self.found_count += 1
                    
                    if self.callback:
                        self.callback(self.found_count, full_path)
        
        return self.results
    
    def search_duplicates(self):
        """Find duplicate files by content hash"""
        self.running = True
        self.results = []
        hash_map = {}
        
        for root, dirs, files in os.walk(self.root_path):
            if not self.running:
                break
                
            for f in files:
                full_path = Path(root) / f
                try:
                    # Compute file hash
                    file_hash = self._compute_hash(full_path)
                    
                    if file_hash in hash_map:
                        hash_map[file_hash].append(full_path)
                    else:
                        hash_map[file_hash] = [full_path]
                        
                    self.found_count += 1
                    
                    if self.callback:
                        self.callback(self.found_count, full_path)
                except:
                    pass
        
        # Filter duplicates
        for hash_val, paths in hash_map.items():
            if len(paths) > 1:
                self.results.append({
                    'hash': hash_val,
                    'paths': paths,
                    'count': len(paths)
                })
        
        return self.results
    
    def search_by_pattern(self, pattern_type):
        """Search for specific file patterns"""
        patterns = {
            'images': ['.jpg', '.jpeg', '.png', '.gif', '.bmp', '.tiff', '.ico', '.svg'],
            'documents': ['.txt', '.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx'],
            'archives': ['.zip', '.rar', '.7z', '.tar', '.gz', '.bz2', '.iso'],
            'executables': ['.exe', '.dll', '.sys', '.bin', '.msi', '.appx', '.deb', '.rpm'],
            'code': ['.py', '.java', '.cpp', '.c', '.h', '.js', '.html', '.css', '.php'],
            'config': ['.ini', '.cfg', '.conf', '.json', '.xml', '.yaml', '.yml'],
            'logs': ['.log', '.txt', '.out', '.err'],
            'databases': ['.db', '.sqlite', '.mdb', '.accdb'],
            'virtual': ['.vhd', '.vhdx', '.vmdk', '.ova', '.ovf'],
            'registry': ['.hive', '.reg', '.dat']
        }
        
        return self.search_by_extension(patterns.get(pattern_type, []))
    
    def _matches_pattern(self, name, pattern, use_regex, regex, case_sensitive):
        """Check if name matches pattern"""
        if use_regex:
            try:
                return bool(regex.search(name))
            except:
                return False
        else:
            if not case_sensitive:
                name = name.lower()
                pattern = pattern.lower()
            
            # Simple wildcard matching
            if '*' in pattern or '?' in pattern:
                import fnmatch
                return fnmatch.fnmatch(name, pattern)
            else:
                return pattern in name
    
    def _search_content(self, file_path, pattern, case_sensitive):
        """Search file content for pattern"""
        try:
            with open(file_path, 'rb') as f:
                # Read first 1MB
                data = f.read(1024 * 1024)
                
                if not case_sensitive:
                    data = data.lower()
                    pattern = pattern.lower()
                
                if isinstance(pattern, str):
                    pattern = pattern.encode('utf-8', errors='ignore')
                
                return pattern in data
        except:
            return False
    
    def _check_size_date(self, path, min_size, max_size, date_from, date_to):
        """Check file size and date constraints"""
        try:
            stat = path.stat()
            
            # Check size
            if min_size and stat.st_size < min_size:
                return False
            if max_size and stat.st_size > max_size:
                return False
            
            # Check date
            mtime = datetime.fromtimestamp(stat.st_mtime)
            if date_from and mtime < date_from:
                return False
            if date_to and mtime > date_to:
                return False
            
            return True
        except:
            return False
    
    def _get_size(self, path):
        """Get size of file or directory"""
        try:
            if path.is_file():
                return path.stat().st_size
            else:
                # Directory size not computed
                return 0
        except:
            return 0
    
    def _compute_hash(self, path):
        """Compute file hash"""
        hasher = hashlib.sha256()
        with open(path, 'rb') as f:
            for chunk in iter(lambda: f.read(65536), b''):
                hasher.update(chunk)
        return hasher.hexdigest()
    
    def stop(self):
        """Stop search"""
        self.running = False
