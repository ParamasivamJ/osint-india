class ProcessingConfig:
    """Configuration for processing parameters"""
    
    # Batch processing settings
    BATCH_SIZE = 20
    MAX_WORKERS = 4
    TIMEOUT_SECONDS = 30
    HISTORICAL_DATA_HOURS = 24
    
    # Cascading analysis thresholds
    STAGE1_KEYWORD_EXIT = 1.5
    STAGE2_CONTEXT_EXIT = 3.0  
    STAGE3_NLP_EXIT = 5.0
    FINAL_THREAT_THRESHOLD = 6.0
    
    def get_batch_size(self) -> int:
        return self.BATCH_SIZE
    
    def get_max_workers(self) -> int:
        return self.MAX_WORKERS
    
    def get_timeout(self) -> int:
        return self.TIMEOUT_SECONDS
    
    def get_historical_data_hours(self) -> int:
        return self.HISTORICAL_DATA_HOURS
    
    def should_use_gpu(self) -> bool:
        return False  # Set to True if GPU available